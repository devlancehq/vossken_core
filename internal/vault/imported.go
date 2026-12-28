package vault

import (
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Items from other password managers (package importer): all items are checked
// with PrepareImportedItem before anything is sealed, then sealed with
// SealPreparedItem and written in one transaction.

// MaxRecordPlaintext is the largest record plaintext the importer writes.
const MaxRecordPlaintext = 256 << 10

var ErrRecordTooLarge = &Error{Code: CodeInvalidArgument, Msg: "The entry is larger than 256 KiB"}

// PrepareImportedItem checks a new item like NewItem, without keys or writing.
// passkeys (from NewPasskeyField) go at the end.
// createdAt is kept if it is between 1970 and tomorrow, else the import time is used.
func PrepareImportedItem(it Item, passkeys []Field, createdAt time.Time) (Item, error) {
	in := Item{Name: it.Name, FolderID: it.FolderID, CreatedAt: importCreatedAt(createdAt)}
	fields, err := mergeFields(nil, it.Fields, nil)
	if err != nil {
		return Item{}, err
	}
	for _, pk := range passkeys {
		if pk.Passkey == nil {
			return Item{}, ErrNotPasskey
		}
		fields = append(fields, pk)
	}
	in.Fields = fields
	if err := validateItem(&in); err != nil {
		return Item{}, err
	}
	pt, err := encodeItem(&in)
	if err != nil {
		return Item{}, err
	}
	defer crypto.Wipe(pt)
	if len(pt) > MaxRecordPlaintext {
		return Item{}, ErrRecordTooLarge
	}
	return in, nil
}

func importCreatedAt(t time.Time) string {
	n := now().UTC()
	if t.IsZero() || t.Unix() < 0 || t.After(n.Add(24*time.Hour)) {
		t = n
	}
	return t.UTC().Format(time.RFC3339)
}

// SealPreparedItem seals a prepared item as a new record in folderID. Writes nothing.
func (v *Vault) SealPreparedItem(device string, it Item, folderID *string) (SealedRecord, error) {
	it.FolderID = folderID
	if err := validateItem(&it); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&it)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, pt)
}
