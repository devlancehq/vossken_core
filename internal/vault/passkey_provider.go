package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Passkey provider support. The private key is a hidden "passkey" field inside a
// normal item. It is created here from a key that package passkey generated and
// read only through UsePasskeyKey, so it never leaves the core.

// NewPasskey is a passkey to store. PrivateKey is PKCS#8 DER (P-256); the caller wipes it.
type NewPasskey struct {
	CredentialID    []byte // 16..1023 bytes
	RPID            string
	UserHandle      []byte // 1..64 bytes
	UserName        string
	UserDisplayName string
	PrivateKey      []byte
}

var (
	// ErrNotPasskey: the field is not a passkey this version can use.
	ErrNotPasskey = &Error{Code: CodeInvalidArgument, Msg: "This field is not a passkey"}
	errBadPasskey = &Error{Code: CodeInvalidArgument, Msg: "The passkey is malformed"}
)

// NewPasskeyField builds the stored field ("v":1, alg -7) with a new field ID.
// Its bytes are built once and then kept as they are. Known limit: the base64
// key stays in memory as long as the decoded record.
func NewPasskeyField(label string, p NewPasskey) (Field, error) {
	if len(p.CredentialID) < 16 || len(p.CredentialID) > 1023 || len(p.UserHandle) == 0 ||
		len(p.UserHandle) > 64 || p.RPID == "" || len(p.PrivateKey) == 0 {
		return Field{}, errBadPasskey
	}
	for _, s := range []string{label, p.RPID, p.UserName, p.UserDisplayName} {
		if !validText(s) {
			return Field{}, errBadPasskey
		}
	}
	createdAt, _ := timestamps()
	var b bytes.Buffer
	b.WriteString(`{"id":`)
	writeJSON(&b, crypto.NewID())
	b.WriteString(`,"kind":"passkey","label":`)
	writeJSON(&b, label)
	b.WriteString(`,"value":{"v":1,"credentialId":`)
	writeJSON(&b, base64.RawURLEncoding.EncodeToString(p.CredentialID))
	b.WriteString(`,"rpId":`)
	writeJSON(&b, p.RPID)
	b.WriteString(`,"userHandle":`)
	writeJSON(&b, base64.RawURLEncoding.EncodeToString(p.UserHandle))
	b.WriteString(`,"userName":`)
	writeJSON(&b, p.UserName)
	b.WriteString(`,"userDisplayName":`)
	writeJSON(&b, p.UserDisplayName)
	b.WriteString(`,"alg":-7,"privateKey":"`)
	key := make([]byte, base64.StdEncoding.EncodedLen(len(p.PrivateKey)))
	base64.StdEncoding.Encode(key, p.PrivateKey)
	b.Write(key) // base64 needs no JSON escaping
	crypto.Wipe(key)
	b.WriteString(`","createdAt":`)
	writeJSON(&b, createdAt)
	b.WriteString(`,"ext":{}},"hidden":true}`)
	raw := b.Bytes()
	f := decodeField(raw)
	if f.Passkey == nil {
		crypto.Wipe(raw)
		return Field{}, errBadPasskey
	}
	return f, nil
}

// UsePasskeyKey decodes the private key, passes it to fn and wipes it afterwards.
// fn must not keep the slice. This is the only way to read the key.
func (f Field) UsePasskeyKey(fn func(pkcs8 []byte) error) error {
	if f.Passkey == nil || f.raw == nil {
		return ErrNotPasskey
	}
	var outer struct {
		Value struct {
			PrivateKey json.RawMessage `json:"privateKey"`
		} `json:"value"`
	}
	if json.Unmarshal(f.raw, &outer) != nil {
		return errBadPasskey
	}
	defer crypto.Wipe(outer.Value.PrivateKey)
	quoted := outer.Value.PrivateKey
	if len(quoted) < 2 || quoted[0] != '"' || quoted[len(quoted)-1] != '"' {
		return errBadPasskey
	}
	enc := quoted[1 : len(quoted)-1]
	key := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))
	defer crypto.Wipe(key)
	n, err := base64.StdEncoding.Strict().Decode(key, enc)
	if err != nil {
		return errBadPasskey
	}
	return fn(key[:n])
}

// NewItemWithPasskey is NewItem plus one passkey field at the end.
func (v *Vault) NewItemWithPasskey(device string, it Item, pk Field) (SealedRecord, error) {
	if pk.Passkey == nil {
		return SealedRecord{}, ErrNotPasskey
	}
	createdAt, _ := timestamps()
	in := Item{Name: it.Name, FolderID: it.FolderID, CreatedAt: createdAt}
	fields, err := mergeFields(nil, it.Fields, nil)
	if err != nil {
		return SealedRecord{}, err
	}
	in.Fields = append(fields, pk)
	if err := validateItem(&in); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&in)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealNew(device, pt)
}

// ErrPasskeyExists: the item already has a passkey for this site and user; ask
// before replacing it.
var ErrPasskeyExists = &Error{Code: CodeConflict, Msg: "This item already has a passkey for this account"}

// AddPasskeyToItem re-seals item rec with pk appended. An existing passkey for
// the same rpId and user handle is replaced only if replace is true, else
// ErrPasskeyExists. Everything else in the item stays as it is.
func (v *Vault) AddPasskeyToItem(device string, rec *Record, pk Field, replace bool) (SealedRecord, error) {
	if err := editable(rec, RecordItem); err != nil {
		return SealedRecord{}, err
	}
	if pk.Passkey == nil {
		return SealedRecord{}, ErrNotPasskey
	}
	fields := make([]Field, 0, len(rec.Item.Fields)+1)
	for _, f := range rec.Item.Fields {
		if f.Passkey != nil && f.Passkey.RPID == pk.Passkey.RPID && f.Passkey.UserHandle == pk.Passkey.UserHandle {
			if !replace {
				return SealedRecord{}, ErrPasskeyExists
			}
			continue
		}
		fields = append(fields, f)
	}
	out := *rec.Item
	out.Fields = append(fields, pk)
	if err := validateItem(&out); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&out)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, pt, false)
}
