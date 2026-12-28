package vault

import (
	"encoding/json"
	"slices"
	"strconv"
)

// Field kinds. String kinds store "value" as a JSON string; structured kinds
// store an object with per-part rules.
const (
	FieldText     = "text"
	FieldUsername = "username"
	FieldEmail    = "email"
	FieldPhone    = "phone"
	FieldURL      = "url"
	FieldDate     = "date"
	FieldNote     = "note"
	FieldPassword = "password"
	FieldPIN      = "pin"

	// FieldWalletWords holds a wallet's recovery words. They can't be copied.
	FieldWalletWords = "walletWords"

	FieldKey     = "key"
	FieldTOTP    = "totp"    // UI: "2FA code"
	FieldPasskey = "passkey" // read-only
)

var stringFieldKinds = map[string]bool{
	FieldText: true, FieldUsername: true, FieldEmail: true, FieldPhone: true, FieldURL: true,
	FieldDate: true, FieldNote: true, FieldPassword: true, FieldPIN: true, FieldWalletWords: true,
}

var alwaysHiddenKinds = map[string]bool{FieldPassword: true, FieldPIN: true, FieldWalletWords: true}

// Field is one field of an item: Value for string kinds, or the matching pointer
// for structured kinds. Known limit: values are Go strings and can't be wiped.
type Field struct {
	ID     string
	Kind   string
	Label  string
	Hidden bool // the user's flag; string kinds only

	Value      string
	Key        *KeyValue
	TOTP       *TOTPValue
	Passkey    *PasskeyInfo     // never contains the private key
	AndroidApp *AndroidAppValue // read-only once stored

	raw json.RawMessage // exact original bytes of read-only fields
}

// IsUnknown reports whether this version doesn't understand the field. Such a
// field is read-only, hidden, and never searched, revealed or copied.
func (f Field) IsUnknown() bool { return f.raw != nil && f.Passkey == nil && f.AndroidApp == nil }

// IsReadOnly reports whether the field can't be edited: unknown fields, passkeys
// and Android app links. They are kept byte for byte when other fields change.
func (f Field) IsReadOnly() bool { return f.raw != nil }

func (f Field) IsStructured() bool {
	return f.Key != nil || f.TOTP != nil || f.Passkey != nil || f.AndroidApp != nil
}

// IsHidden reports whether views hide the value. password, pin and
// walletWords are always hidden; structured kinds show only their Summary, and their secret parts
// follow PartPolicy.
func (f Field) IsHidden() bool {
	switch {
	case f.IsUnknown():
		return true
	case f.IsStructured():
		return false
	}
	return f.Hidden || alwaysHiddenKinds[f.Kind]
}

// Summary is the safe one-line text of a structured field, such as
// "id_ed25519" or "Passkey · github.com". It never contains a secret part, and is
// "" for a key without a file name.
func (f Field) Summary() string {
	switch {
	case f.Key != nil:
		return f.Key.FileName
	case f.TOTP != nil:
		return "2FA code"
	case f.Passkey != nil:
		return "Passkey · " + f.Passkey.RPID
	case f.AndroidApp != nil:
		return "Android app · " + f.AndroidApp.Package
	}
	return ""
}

// Parts: what may leave the core. The API's get-item, reveal and copy calls
// always go through Policy, Reveal and Copy.

// PartPolicy says how a part of a field may leave the core.
type PartPolicy struct {
	Hidden     bool
	Revealable bool // an explicit reveal call may return it
	Copyable   bool // a copy call may return it (for the clipboard)
}

var (
	visible        = PartPolicy{Revealable: true, Copyable: true}
	secret         = PartPolicy{Hidden: true, Revealable: true, Copyable: true}
	secretNoCopy   = PartPolicy{Hidden: true, Revealable: true}
	visibleNoCopy  = PartPolicy{Revealable: true}
	ErrPartRefused = &Error{Code: CodeInvalidArgument, Msg: "This part of the field can't be shown or copied"}
)

// partPolicies per structured kind. A part that isn't listed can never leave the
// core (the passkey private key is deliberately absent).
var partPolicies = map[string]map[string]PartPolicy{
	FieldKey:        {"value": secret, "fileName": visible},
	FieldTOTP:       {"secret": secret, "issuer": visible, "account": visible},
	FieldPasskey:    {"rpId": visibleNoCopy, "userName": visibleNoCopy, "userDisplayName": visibleNoCopy},
	FieldAndroidApp: {"package": visible},
}

// Policy returns the policy of part ("value" for string kinds).
func (f Field) Policy(part string) (PartPolicy, bool) {
	if f.IsUnknown() {
		return PartPolicy{}, false
	}
	if !f.IsStructured() {
		if part != "value" {
			return PartPolicy{}, false
		}
		switch {
		case f.Kind == FieldWalletWords:
			return secretNoCopy, true
		case f.IsHidden():
			return secret, true
		}
		return visible, true
	}
	p, ok := partPolicies[f.Kind][part]
	return p, ok
}

// Reveal returns a part for display after an explicit user action.
func (f Field) Reveal(part string) (string, error) {
	p, ok := f.Policy(part)
	if !ok || !p.Revealable {
		return "", ErrPartRefused
	}
	return f.part(part), nil
}

// Copy returns a part for the clipboard. Wallet words and passkey parts can't be copied.
func (f Field) Copy(part string) (string, error) {
	p, ok := f.Policy(part)
	if !ok || !p.Copyable {
		return "", ErrPartRefused
	}
	return f.part(part), nil
}

// PartEmpty reports whether a part holds no value, so the app can skip the row
// without revealing anything.
func (f Field) PartEmpty(part string) bool {
	if _, ok := f.Policy(part); !ok {
		return false
	}
	return f.part(part) == ""
}

func (f Field) part(part string) string {
	switch {
	case !f.IsStructured():
		return f.Value
	case f.Key != nil:
		return map[string]string{"value": f.Key.Value, "fileName": f.Key.FileName}[part]
	case f.TOTP != nil:
		return map[string]string{"secret": f.TOTP.Secret, "issuer": f.TOTP.Issuer, "account": f.TOTP.Account}[part]
	case f.Passkey != nil:
		return map[string]string{"rpId": f.Passkey.RPID, "userName": f.Passkey.UserName,
			"userDisplayName": f.Passkey.UserDisplayName}[part]
	case f.AndroidApp != nil:
		return map[string]string{"package": f.AndroidApp.Package}[part]
	}
	return ""
}

// JSON

type fieldJSON struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Label  string `json:"label"`
	Value  any    `json:"value"`
	Hidden bool   `json:"hidden"`
}

func (f Field) toJSON() fieldJSON {
	j := fieldJSON{ID: f.ID, Kind: f.Kind, Label: f.Label, Value: f.Value, Hidden: f.Hidden}
	switch {
	case f.Key != nil:
		j.Value = f.Key
	case f.TOTP != nil:
		j.Value = f.TOTP
	}
	return j
}

// decodeField never fails: anything that isn't exactly a known field becomes an
// unknown field that keeps its exact bytes.
func decodeField(raw json.RawMessage) Field {
	if f, ok := decodeKnownField(raw); ok {
		return f
	}
	f := Field{Hidden: true, raw: append(json.RawMessage(nil), raw...)}
	if ms, ok := parseObject(raw); ok { // expose only id, kind and label
		for _, m := range ms {
			s, err := decodeString(m.value)
			if err != nil {
				continue
			}
			switch m.key {
			case "id":
				f.ID = s
			case "kind":
				f.Kind = s
			case "label":
				f.Label = s
			}
		}
	}
	return f
}

func decodeKnownField(raw json.RawMessage) (Field, bool) {
	ms, ok := parseObject(raw)
	if !ok || len(ms) != 5 {
		return Field{}, false
	}
	var f Field
	var value json.RawMessage
	var err error
	for _, m := range ms {
		switch m.key {
		case "id":
			f.ID, err = decodeString(m.value)
		case "kind":
			f.Kind, err = decodeString(m.value)
		case "label":
			f.Label, err = decodeString(m.value)
		case "value":
			value = m.value
		case "hidden":
			f.Hidden, err = decodeBool(m.value)
		default:
			return Field{}, false
		}
		if err != nil {
			return Field{}, false
		}
	}
	switch f.Kind {
	case FieldKey:
		f.Key, err = decodeKey(value)
	case FieldTOTP:
		f.TOTP, err = decodeTOTP(value)
	case FieldPasskey:
		f.Passkey, err = decodePasskey(value)
		f.raw = append(json.RawMessage(nil), raw...) // kept exactly; never re-encoded
	case FieldAndroidApp:
		f.AndroidApp, err = decodeAndroidApp(value)
		f.raw = append(json.RawMessage(nil), raw...)
	default:
		if !stringFieldKinds[f.Kind] {
			return Field{}, false
		}
		f.Value, err = decodeString(value)
	}
	return f, err == nil
}

// strictObject decodes an object with exactly the required keys plus any of the
// optional ones. Anything else is an error.
func strictObject(v json.RawMessage, required []string, optional []string, set func(key string, val json.RawMessage) error) error {
	ms, ok := parseObject(v)
	if !ok {
		return errUnsupported
	}
	allowed := map[string]bool{}
	for _, k := range append(append([]string{}, required...), optional...) {
		allowed[k] = true
	}
	present := map[string]bool{}
	for _, m := range ms {
		if !allowed[m.key] {
			return errUnsupported
		}
		present[m.key] = true
		if err := set(m.key, m.value); err != nil {
			return err
		}
	}
	for _, k := range required {
		if !present[k] {
			return errUnsupported
		}
	}
	return nil
}

// decodeInt accepts only a canonical integer (no leading zeros, fraction or exponent).
func decodeInt(v json.RawMessage) (int, error) {
	n, err := strconv.Atoi(string(v))
	if err != nil || strconv.Itoa(n) != string(v) {
		return 0, errUnsupported
	}
	return n, nil
}

// Parts lists the parts that may leave the core, sorted. The passkey private key
// is never listed.
func (f Field) Parts() []string {
	if f.IsUnknown() {
		return nil
	}
	if !f.IsStructured() {
		return []string{"value"}
	}
	parts := make([]string, 0, len(partPolicies[f.Kind]))
	for p := range partPolicies[f.Kind] {
		parts = append(parts, p)
	}
	slices.Sort(parts)
	return parts
}
