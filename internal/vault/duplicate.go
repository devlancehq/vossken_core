package vault

import (
	"strings"
	"unicode"
)

// ErrCopyNameEmpty: a duplicate needs a name (the app supplies the translated text).
var ErrCopyNameEmpty = &Error{Code: CodeInvalidArgument, Msg: "The name of the copy must not be empty"}

// DuplicateSkips counts the fields that were not copied.
type DuplicateSkips struct {
	Passkeys int // passkeys are never duplicated
	Unknown  int // fields this version doesn't understand
}

// DuplicateItem builds a new item from rec inside the core: new ID, item key,
// createdAt and field IDs, the given name, in folderID. Passkeys and unknown
// fields are not copied (they are counted), nor is conflictOf or any unknown
// top-level key. Only items can be duplicated. Writes nothing.
func (v *Vault) DuplicateItem(device string, rec *Record, name string, folderID *string) (SealedRecord, DuplicateSkips, error) {
	var skips DuplicateSkips
	if err := editable(rec, RecordItem); err != nil {
		return SealedRecord{}, skips, err
	}
	if strings.TrimFunc(name, unicode.IsSpace) == "" {
		return SealedRecord{}, skips, ErrCopyNameEmpty
	}
	fields := make([]Field, 0, len(rec.Item.Fields))
	for _, f := range rec.Item.Fields {
		switch {
		case f.Kind == FieldPasskey: // also a passkey with an unknown "v"
			skips.Passkeys++
		case f.AndroidApp != nil: // copied as a new link (same app, new field ID)
			fields = append(fields, Field{Kind: FieldAndroidApp, Label: f.Label, AndroidApp: f.AndroidApp})
		case f.IsReadOnly():
			skips.Unknown++
		default:
			c := f
			c.ID = "" // NewItem assigns a fresh ID
			fields = append(fields, c)
		}
	}
	sr, err := v.NewItem(device, Item{Name: name, FolderID: folderID, Fields: fields})
	if err != nil {
		return SealedRecord{}, DuplicateSkips{}, err
	}
	return sr, skips, nil
}
