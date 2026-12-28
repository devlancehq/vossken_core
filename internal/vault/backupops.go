package vault

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"sync"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Building blocks for package backup. The backup key never leaves these calls.

// SealBackupBody seals a backup's record list with the backup key and the backup AAD.
func (v *Vault) SealBackupBody(exportedAt string, headerSHA256, plaintext []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var body []byte
	err := v.withKeys(func(k *unlockedKeys) error {
		bk, err := crypto.DeriveBackupKey(k.accountKey)
		if err != nil {
			return err
		}
		defer crypto.Wipe(bk)
		aad, err := crypto.BackupAAD(v.header.VaultID, exportedAt, headerSHA256)
		if err != nil {
			return err
		}
		body, err = crypto.Seal(bk, plaintext, aad)
		return err
	})
	return body, err
}

// OpenBackupBody opens a backup body. Any failure is TAMPERED.
func (v *Vault) OpenBackupBody(exportedAt string, headerSHA256, body []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	var pt []byte
	err := v.withKeys(func(k *unlockedKeys) error {
		bk, err := crypto.DeriveBackupKey(k.accountKey)
		if err != nil {
			return err
		}
		defer crypto.Wipe(bk)
		aad, err := crypto.BackupAAD(v.header.VaultID, exportedAt, headerSHA256)
		if err != nil {
			return tampered(err)
		}
		if pt, err = crypto.Open(bk, body, aad); err != nil {
			return tampered(err)
		}
		return nil
	})
	return pt, err
}

var sameVaultMu sync.Mutex

// SameVault reports whether o is the same vault as v: same ID and the same
// account key (compared in constant time). Both must be unlocked.
func (v *Vault) SameVault(o *Vault) (bool, error) {
	if v == o {
		return true, nil
	}
	// SameVault is the only place that holds two vault mutexes; serializing it rules
	// out a lock-order deadlock.
	sameVaultMu.Lock()
	defer sameVaultMu.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	o.mu.Lock()
	defer o.mu.Unlock()
	if v.keys == nil || o.keys == nil {
		return false, ErrLocked
	}
	sameID := subtle.ConstantTimeCompare([]byte(v.header.VaultID), []byte(o.header.VaultID))
	sameKey := subtle.ConstantTimeCompare(v.keys.accountKey, o.keys.accountKey)
	return sameID&sameKey == 1, nil
}

// recordPlaintext returns the plaintext as it would be written, keeping unknown
// content byte for byte.
func recordPlaintext(rec *Record) ([]byte, error) {
	switch rec.Kind {
	case RecordItem:
		return encodeItem(rec.Item)
	case RecordFolder:
		return encodeFolder(rec.Folder), nil
	case RecordDevice:
		return encodeDevice(rec.Device), nil
	case RecordTombstone:
		return bytes.Clone(tombstonePlaintext), nil
	case RecordUnsupported:
		return bytes.Clone(rec.raw), nil
	}
	return nil, errors.New("vault: unknown record kind")
}

// Reseal seals rec's content under new metadata, for example an imported record
// written as a new edit. The ID must stay the same (the item key is bound to it).
func (v *Vault) Reseal(rec *Record, meta RecordMeta) (SealedRecord, error) {
	if meta.ID != rec.Meta.ID || meta.Deleted != (rec.Kind == RecordTombstone) {
		return SealedRecord{}, errors.New("vault: Reseal metadata does not match the record")
	}
	pt, err := recordPlaintext(rec)
	if err != nil {
		return SealedRecord{}, err
	}
	defer crypto.Wipe(pt)
	v.mu.Lock()
	defer v.mu.Unlock()
	var sr SealedRecord
	err = v.withKeys(func(k *unlockedKeys) error {
		itemKey, err := unwrapItemKey(k.accountKey, v.header.VaultID, SealedRecord{Meta: rec.Meta, WrappedKey: rec.wrappedKey})
		if err != nil {
			return err
		}
		defer crypto.Wipe(itemKey)
		blob, err := sealBlob(itemKey, pt, meta, v.header.VaultID)
		if err != nil {
			return err
		}
		sr = SealedRecord{Meta: meta, WrappedKey: bytes.Clone(rec.wrappedKey), Blob: blob}
		return nil
	})
	return sr, err
}

// CopyOptions change a record while it is copied as a new record.
type CopyOptions struct {
	Parent     *string       // new parent, already remapped; nil = top level
	NameSuffix string        // e.g. " (conflict copy)"
	ConflictOf string        // set conflictOf (items only)
	Conflict   *ConflictInfo // set with ConflictOf
}

// CopyAsNew writes rec's content as a new record (new ID, new item key), for
// import from another vault and for conflict copies. Unknown content is kept;
// unsupported records are copied byte for byte.
func (v *Vault) CopyAsNew(device string, rec *Record, opt CopyOptions) (SealedRecord, error) {
	var pt []byte
	var err error
	switch rec.Kind {
	case RecordItem:
		it := *rec.Item
		it.Fields = append([]Field(nil), rec.Item.Fields...)
		it.FolderID, it.Name = opt.Parent, it.Name+opt.NameSuffix
		if opt.ConflictOf != "" {
			it.setConflict(opt.ConflictOf, opt.Conflict)
		}
		if err := validateItem(&it); err != nil {
			return SealedRecord{}, err
		}
		pt, err = encodeItem(&it)
	case RecordFolder:
		f := *rec.Folder
		f.ParentID, f.Name = opt.Parent, f.Name+opt.NameSuffix
		if err := validateFolder(&f); err != nil {
			return SealedRecord{}, err
		}
		pt = encodeFolder(&f)
	case RecordUnsupported:
		pt = bytes.Clone(rec.raw)
	case RecordDevice:
		return SealedRecord{}, ErrWrongRecordKind // a device record is never copied
	default:
		return SealedRecord{}, ErrRecordDeleted
	}
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, pt)
}

// SameFolderName reports whether two folder names count as the same in one parent.
func SameFolderName(a, b string) bool { return sameFolderName(a, b) }

// NewerEdit decides "newest edit wins" between two concurrent versions: the later
// modifiedAt wins, and on a tie the larger device ID, so every device agrees.
func NewerEdit(a, b *Record) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a.Meta.ModifiedAt)
	tb, errB := time.Parse(time.RFC3339Nano, b.Meta.ModifiedAt)
	if errA == nil && errB == nil && !ta.Equal(tb) {
		return ta.After(tb)
	}
	return a.Meta.ModifiedBy > b.Meta.ModifiedBy
}
