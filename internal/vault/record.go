package vault

import (
	"bytes"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// RecordMeta is a record's plaintext metadata. It is the single source for both
// the record AAD and the records table columns: the store rebuilds it from the
// columns on every read, so editing any column makes the blob fail to open.
type RecordMeta struct {
	ID            string
	VersionVector VersionVector // stored byte-exact as VersionVector.String()
	Deleted       bool
	ModifiedAt    string // RFC 3339 UTC, stored byte for byte
	ModifiedBy    string // device ID
}

// AAD returns the record AAD for this metadata in vault vaultID.
func (m RecordMeta) AAD(vaultID string) (string, error) {
	return crypto.RecordAAD(crypto.RecordAADInput{
		VaultID:       vaultID,
		RecordID:      m.ID,
		VersionVector: m.VersionVector.String(),
		Deleted:       m.Deleted,
		ModifiedAt:    m.ModifiedAt,
		ModifiedBy:    m.ModifiedBy,
	})
}

// SealedRecord is one stored row. Nothing in it is readable without the account key.
type SealedRecord struct {
	Meta       RecordMeta
	WrappedKey []byte // item key, sealed with the account key
	Blob       []byte // record JSON, sealed with the item key
}

// RecordKind says what a decoded record is.
type RecordKind int

const (
	RecordItem RecordKind = iota + 1
	RecordFolder
	RecordTombstone
	// RecordUnsupported: authentic, but written by a newer version. Kept byte for
	// byte and read-only.
	RecordUnsupported
	// RecordDevice: a device record (device.go), never an item.
	RecordDevice
)

// Record is a decoded record. Item or Folder is set for RecordItem or RecordFolder.
type Record struct {
	Meta   RecordMeta
	Kind   RecordKind
	Item   *Item
	Folder *Folder
	Device *DeviceInfo // RecordDevice

	wrappedKey []byte // reused across edits (the item key never changes)
	raw        []byte // exact plaintext of an unsupported record
}

var (
	// ErrNeedsNewerVersion: the record is from a newer Vossken and can't be edited here.
	ErrNeedsNewerVersion = &Error{Code: CodeInvalidArgument, Msg: "This entry needs a newer Vossken version"}
	ErrRecordDeleted     = &Error{Code: CodeNotFound, Msg: "The entry was deleted"}
	ErrWrongRecordKind   = &Error{Code: CodeInvalidArgument, Msg: "The entry is not of this kind"}
	ErrFieldReadOnly     = &Error{Code: CodeInvalidArgument, Msg: "This field needs a newer Vossken version and can't be changed"}
	// ErrFieldNotRemovable: a removeReadOnly ID that isn't a read-only field of the
	// item, or is empty or listed twice.
	ErrFieldNotRemovable = &Error{Code: CodeInvalidArgument, Msg: "This field can't be removed this way"}
)

// now is the clock for createdAt and modifiedAt; tests replace it.
var now = time.Now

func timestamps() (createdAt, modifiedAt string) {
	t := now().UTC()
	return t.Format(time.RFC3339), t.Format(time.RFC3339Nano)
}

// Creating records

// NewItem creates a new item record with a new ID and item key. Empty field IDs
// get a random ID. Writes nothing.
func (v *Vault) NewItem(device string, it Item) (SealedRecord, error) {
	createdAt, _ := timestamps()
	in := Item{Name: it.Name, FolderID: it.FolderID, CreatedAt: createdAt}
	fields, err := mergeFields(nil, it.Fields, nil)
	if err != nil {
		return SealedRecord{}, err
	}
	in.Fields = fields
	if err := validateItem(&in); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&in)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, pt)
}

// NewFolder creates a new folder record. Writes nothing; the store checks the
// name and loops against the whole tree.
func (v *Vault) NewFolder(device string, f Folder) (SealedRecord, error) {
	createdAt, _ := timestamps()
	in := Folder{Name: f.Name, ParentID: f.ParentID, CreatedAt: createdAt}
	if err := validateFolder(&in); err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, encodeFolder(&in))
}

func (v *Vault) sealNew(device string, plaintext []byte) (SealedRecord, error) {
	vv, err := VersionVector{}.Bump(device)
	if err != nil {
		crypto.Wipe(plaintext)
		return SealedRecord{}, err
	}
	_, modifiedAt := timestamps()
	meta := RecordMeta{ID: crypto.NewID(), VersionVector: vv, ModifiedAt: modifiedAt, ModifiedBy: device}
	return v.sealWithMeta(meta, plaintext)
}

// Opening records

// OpenRecord checks and decrypts a sealed record. Any authentication failure is
// TAMPERED. A record this version can't represent is RecordUnsupported, not an
// error: it must be kept.
func (v *Vault) OpenRecord(sr SealedRecord) (*Record, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var rec *Record
	err := v.withKeys(func(k *unlockedKeys) error {
		itemKey, err := unwrapItemKey(k.accountKey, v.header.VaultID, sr)
		if err != nil {
			return err
		}
		defer crypto.Wipe(itemKey)
		aad, err := sr.Meta.AAD(v.header.VaultID)
		if err != nil {
			return tampered(err)
		}
		pt, err := crypto.Open(itemKey, sr.Blob, aad)
		if err != nil {
			return tampered(err)
		}
		rec, err = decodeRecord(sr, pt)
		return err
	})
	return rec, err
}

func unwrapItemKey(accountKey []byte, vaultID string, sr SealedRecord) ([]byte, error) {
	keyAAD, err := crypto.ItemKeyAAD(vaultID, sr.Meta.ID)
	if err != nil {
		return nil, tampered(err)
	}
	itemKey, err := crypto.Open(accountKey, sr.WrappedKey, keyAAD)
	if err != nil {
		return nil, tampered(err)
	}
	if len(itemKey) != crypto.KeySize {
		crypto.Wipe(itemKey)
		return nil, tampered(errors.New("item key has wrong size"))
	}
	return itemKey, nil
}

// decodeRecord takes ownership of pt: kept for unsupported records, wiped otherwise.
func decodeRecord(sr SealedRecord, pt []byte) (*Record, error) {
	rec := &Record{Meta: sr.Meta, wrappedKey: bytes.Clone(sr.WrappedKey)}
	isTombstone := bytes.Equal(pt, tombstonePlaintext)
	if sr.Meta.Deleted != isTombstone {
		crypto.Wipe(pt)
		return nil, tampered(errors.New("deleted flag does not match plaintext"))
	}
	if isTombstone {
		rec.Kind = RecordTombstone
		return rec, nil
	}
	d, err := decodePlaintext(pt)
	if err != nil {
		rec.Kind, rec.raw = RecordUnsupported, pt
		return rec, nil
	}
	rec.Kind, rec.Item, rec.Folder, rec.Device = d.kind, d.item, d.folder, d.device
	crypto.Wipe(pt)
	return rec, nil
}

// Editing records

// UpdateItem re-seals an item with new content: same ID and item key,
// createdAt and the conflict details kept, version bumped for device. Read-only fields stay
// in place byte for byte; sending one of their IDs is ErrFieldReadOnly.
func (v *Vault) UpdateItem(device string, rec *Record, it Item) (SealedRecord, error) {
	return v.UpdateItemRemoving(device, rec, it, nil)
}

// UpdateItemRemoving is UpdateItem that also removes the read-only fields listed
// in removeReadOnly. Each ID must be a read-only field of rec, otherwise
// ErrFieldNotRemovable and nothing is built. A removed ID can't be reused in the
// same change.
func (v *Vault) UpdateItemRemoving(device string, rec *Record, it Item, removeReadOnly []string) (SealedRecord, error) {
	if err := editable(rec, RecordItem); err != nil {
		return SealedRecord{}, err
	}
	fields, err := mergeFields(rec.Item.Fields, it.Fields, removeReadOnly)
	if err != nil {
		return SealedRecord{}, err
	}
	out := Item{
		Name:       it.Name,
		FolderID:   it.FolderID,
		CreatedAt:  rec.Item.CreatedAt, // never changed by edits
		ConflictOf: rec.Item.ConflictOf,
		Conflict:   rec.Item.Conflict,
		Fields:     fields,
		extra:      rec.Item.extra, // unknown top-level keys are kept
	}
	if err := validateItem(&out); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&out)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, pt, false)
}

// UpdateFolder re-seals a folder with a new name or parent.
func (v *Vault) UpdateFolder(device string, rec *Record, f Folder) (SealedRecord, error) {
	if err := editable(rec, RecordFolder); err != nil {
		return SealedRecord{}, err
	}
	out := Folder{Name: f.Name, ParentID: f.ParentID, CreatedAt: rec.Folder.CreatedAt, extra: rec.Folder.extra}
	if err := validateFolder(&out); err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, encodeFolder(&out), false)
}

// DeleteRecord turns a record into a tombstone ({"deleted":true}, same ID and
// item key). Tombstones are kept so sync and import see the delete. Unsupported
// records may be deleted, but not edited.
func (v *Vault) DeleteRecord(device string, rec *Record) (SealedRecord, error) {
	if rec == nil {
		return SealedRecord{}, ErrWrongRecordKind
	}
	switch rec.Kind {
	case RecordTombstone:
		return SealedRecord{}, ErrRecordDeleted
	}
	return v.sealEdit(device, rec, bytes.Clone(tombstonePlaintext), true)
}

func editable(rec *Record, want RecordKind) error {
	switch {
	case rec == nil:
		return ErrWrongRecordKind
	case rec.Kind == RecordUnsupported:
		return ErrNeedsNewerVersion
	case rec.Kind == RecordTombstone:
		return ErrRecordDeleted
	case rec.Kind != want:
		return ErrWrongRecordKind
	}
	return nil
}

func (v *Vault) sealEdit(device string, rec *Record, plaintext []byte, deleted bool) (SealedRecord, error) {
	defer crypto.Wipe(plaintext)
	vv, err := rec.Meta.VersionVector.Bump(device)
	if err != nil {
		return SealedRecord{}, err
	}
	_, modifiedAt := timestamps()
	meta := RecordMeta{ID: rec.Meta.ID, VersionVector: vv, Deleted: deleted, ModifiedAt: modifiedAt, ModifiedBy: device}

	v.mu.Lock()
	defer v.mu.Unlock()
	var sr SealedRecord
	err = v.withKeys(func(k *unlockedKeys) error {
		itemKey, err := unwrapItemKey(k.accountKey, v.header.VaultID, SealedRecord{Meta: rec.Meta, WrappedKey: rec.wrappedKey})
		if err != nil {
			return err
		}
		defer crypto.Wipe(itemKey)
		blob, err := sealBlob(itemKey, plaintext, meta, v.header.VaultID)
		if err != nil {
			return err
		}
		sr = SealedRecord{Meta: meta, WrappedKey: bytes.Clone(rec.wrappedKey), Blob: blob}
		return nil
	})
	return sr, err
}

func sealBlob(itemKey, plaintext []byte, meta RecordMeta, vaultID string) ([]byte, error) {
	aad, err := meta.AAD(vaultID)
	if err != nil {
		return nil, err
	}
	return crypto.Seal(itemKey, plaintext, aad)
}

// Field merging and validation

// mergeFields builds the new field list: the editable fields from input, in
// order, with each read-only field of old kept at its old index (or at the end
// if the list got shorter), except those listed in remove.
func mergeFields(old, input []Field, remove []string) ([]Field, error) {
	removeSet := make(map[string]bool, len(remove))
	for _, id := range remove {
		if id == "" || removeSet[id] {
			return nil, ErrFieldNotRemovable
		}
		removeSet[id] = true
	}
	readOnlyIDs := map[string]bool{} // removed IDs included: they are never reused here
	removed := map[string]bool{}
	var readOnly []int // indexes in old
	for i, f := range old {
		if !f.IsReadOnly() {
			continue
		}
		if f.ID != "" {
			readOnlyIDs[f.ID] = true
		}
		if f.ID != "" && removeSet[f.ID] {
			removed[f.ID] = true
			continue
		}
		readOnly = append(readOnly, i)
	}
	if len(removed) != len(removeSet) {
		return nil, ErrFieldNotRemovable
	}
	known := make([]Field, 0, len(input))
	for _, f := range input {
		if f.IsReadOnly() || readOnlyIDs[f.ID] {
			return nil, ErrFieldReadOnly
		}
		nf, err := normalizeField(f)
		if err != nil {
			return nil, err
		}
		if nf.ID == "" {
			nf.ID = crypto.NewID()
		}
		if nf.AndroidApp != nil {
			nf = sealAndroidApp(nf) // read-only from now on
		}
		known = append(known, nf)
	}

	out := make([]Field, 0, len(known)+len(readOnly))
	ki, ui := 0, 0
	for len(out) < len(known)+len(readOnly) {
		if ui < len(readOnly) && (readOnly[ui] <= len(out) || ki == len(known)) {
			out = append(out, old[readOnly[ui]])
			ui++
		} else {
			out = append(out, known[ki])
			ki++
		}
	}
	return out, nil
}

// normalizeField checks one editable field from the app and keeps only the value
// that matches its kind. Passkeys can't be created or edited here.
func normalizeField(f Field) (Field, error) {
	out := Field{ID: f.ID, Kind: f.Kind, Label: f.Label, Hidden: f.Hidden}
	var err error
	if _, structured := partPolicies[f.Kind]; structured {
		// Has no effect on reads, but is written as true like password and pin.
		out.Hidden = true
	}
	switch f.Kind {
	case FieldKey:
		out.Key, err = normalizeKey(f.Key)
	case FieldTOTP:
		out.TOTP, err = normalizeTOTP(f.TOTP)
	case FieldPasskey:
		return Field{}, ErrFieldReadOnly
	case FieldAndroidApp:
		out.AndroidApp, err = normalizeAndroidApp(f.AndroidApp)
	default:
		if !stringFieldKinds[f.Kind] {
			return Field{}, invalidArg("Unknown field kind")
		}
		out.Value = f.Value
		if f.Kind == FieldWalletWords {
			out.Value = normalizeWalletWords(f.Value)
		}
		if alwaysHiddenKinds[f.Kind] {
			out.Hidden = true
		}
	}
	return out, err
}

const maxFieldIDBytes = 64

func validateItem(it *Item) error {
	if !validText(it.Name) {
		return invalidArg("The name contains invalid characters")
	}
	if it.FolderID != nil && crypto.ValidateID(*it.FolderID) != nil {
		return invalidArg("Invalid folder ID")
	}
	seen := map[string]bool{}
	for _, f := range it.Fields {
		if f.IsReadOnly() {
			if f.ID != "" {
				seen[f.ID] = true
			}
			continue
		}
		if f.ID == "" || len(f.ID) > maxFieldIDBytes || !utf8.ValidString(f.ID) {
			return invalidArg("Invalid field ID")
		}
		if seen[f.ID] {
			return invalidArg("Duplicate field ID")
		}
		seen[f.ID] = true
		if !validText(f.Label) || !validText(f.Value) {
			return invalidArg("A field contains invalid characters")
		}
	}
	return nil
}

func validateFolder(f *Folder) error {
	if !validText(f.Name) {
		return invalidArg("The name contains invalid characters")
	}
	if err := checkFolderNameShape(f.Name); err != nil {
		return err
	}
	if f.ParentID != nil && crypto.ValidateID(*f.ParentID) != nil {
		return invalidArg("Invalid parent folder ID")
	}
	return nil
}

func invalidArg(msg string) error { return &Error{Code: CodeInvalidArgument, Msg: msg} }
