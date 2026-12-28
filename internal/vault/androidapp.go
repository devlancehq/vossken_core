package vault

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// AndroidAppValue is an Android app link: the app that may use the item's login.
// Stored value:
//
//	{"package":"com.example.mail","sha256":["<64 hex>",…],"sha512":["<128 hex>",…]}
//
// The hashes are of the app's signing certificates. A link with no hash isn't
// confirmed yet: it only suggests the item, and the first fill asks the user and
// then records the certificates.
//
// Like passkeys, a stored link is read-only: the app can show or remove it, never
// edit it. Apple platforms show it but never match it.
type AndroidAppValue struct {
	Package string   `json:"package"`
	SHA256  []string `json:"sha256"`
	SHA512  []string `json:"sha512"`
}

// FieldAndroidApp is the kind of an Android app link.
const FieldAndroidApp = "androidApp"

// MaxAppCerts limits the hashes per algorithm (Android caps caller info at 64 too).
const MaxAppCerts = 64

var androidPackage = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)

// ValidAndroidPackage reports whether s is a well-formed package name.
func ValidAndroidPackage(s string) bool { return len(s) <= 255 && androidPackage.MatchString(s) }

var errBadAndroidApp = &Error{Code: CodeInvalidArgument, Msg: "The Android app link is malformed"}

// Confirmed reports whether the link holds at least one certificate hash.
func (a *AndroidAppValue) Confirmed() bool { return len(a.SHA256)+len(a.SHA512) > 0 }

// Matches reports whether the app with this package and these certificate hashes
// is the linked app (same package, at least one hash in common).
func (a *AndroidAppValue) Matches(pkg string, sha256, sha512 []string) bool {
	if a.Package != pkg {
		return false
	}
	for _, h := range sha256 {
		if slices.Contains(a.SHA256, h) {
			return true
		}
	}
	for _, h := range sha512 {
		if slices.Contains(a.SHA512, h) {
			return true
		}
	}
	return false
}

// normalizeAndroidApp checks a link from input: valid package, lowercase-hex hashes
// of the right length, no duplicates, at most MaxAppCerts each.
func normalizeAndroidApp(a *AndroidAppValue) (*AndroidAppValue, error) {
	if a == nil || !ValidAndroidPackage(a.Package) {
		return nil, errBadAndroidApp
	}
	sha256, ok := hashList(a.SHA256, 64)
	if !ok {
		return nil, errBadAndroidApp
	}
	sha512, ok := hashList(a.SHA512, 128)
	if !ok {
		return nil, errBadAndroidApp
	}
	return &AndroidAppValue{Package: a.Package, SHA256: sha256, SHA512: sha512}, nil
}

func hashList(in []string, size int) ([]string, bool) {
	if len(in) > MaxAppCerts {
		return nil, false
	}
	out := make([]string, 0, len(in))
	for _, h := range in {
		if len(h) != size || !isLowerHex(h) || slices.Contains(out, h) {
			return nil, false
		}
		out = append(out, h)
	}
	return out, true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func decodeAndroidApp(v json.RawMessage) (*AndroidAppValue, error) {
	a := &AndroidAppValue{}
	err := strictObject(v, []string{"package", "sha256", "sha512"}, nil,
		func(k string, val json.RawMessage) (err error) {
			switch k {
			case "package":
				a.Package, err = decodeString(val)
			case "sha256":
				a.SHA256, err = decodeStringList(val)
			case "sha512":
				a.SHA512, err = decodeStringList(val)
			}
			return err
		})
	if err != nil {
		return nil, errUnsupported
	}
	n, err := normalizeAndroidApp(a)
	if err != nil {
		return nil, errUnsupported
	}
	return n, nil
}

// decodeStringList decodes a JSON array of strings.
func decodeStringList(v json.RawMessage) ([]string, error) {
	v = bytes.TrimSpace(v)
	if len(v) == 0 || v[0] != '[' {
		return nil, errUnsupported
	}
	var raw []json.RawMessage
	if json.Unmarshal(v, &raw) != nil {
		return nil, errUnsupported
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		s, err := decodeString(r)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// sealAndroidApp stores the link's exact bytes, which makes the field read-only.
func sealAndroidApp(f Field) Field {
	var b bytes.Buffer
	b.WriteString(`{"id":`)
	writeJSON(&b, f.ID)
	b.WriteString(`,"kind":"androidApp","label":`)
	writeJSON(&b, f.Label)
	b.WriteString(`,"value":`)
	writeJSON(&b, f.AndroidApp)
	b.WriteString(`,"hidden":false}`)
	f.Hidden = false
	f.raw = b.Bytes()
	return f
}

// NewAndroidAppField builds a stored link with a new field ID. An empty label becomes "Android app".
func NewAndroidAppField(label string, a AndroidAppValue) (Field, error) {
	n, err := normalizeAndroidApp(&a)
	if err != nil {
		return Field{}, err
	}
	if label == "" {
		label = "Android app"
	}
	if !validText(label) {
		return Field{}, errBadAndroidApp
	}
	return sealAndroidApp(Field{ID: crypto.NewID(), Kind: FieldAndroidApp, Label: label, AndroidApp: n}), nil
}

// WithAppCerts returns a copy of the link with these hashes added (confirmed at
// the first fill). The field ID and label stay the same.
func (f Field) WithAppCerts(sha256, sha512 []string) (Field, error) {
	if f.AndroidApp == nil {
		return Field{}, errBadAndroidApp
	}
	a := AndroidAppValue{Package: f.AndroidApp.Package,
		SHA256: slices.Clone(f.AndroidApp.SHA256), SHA512: slices.Clone(f.AndroidApp.SHA512)}
	for _, h := range sha256 {
		if !slices.Contains(a.SHA256, h) {
			a.SHA256 = append(a.SHA256, h)
		}
	}
	for _, h := range sha512 {
		if !slices.Contains(a.SHA512, h) {
			a.SHA512 = append(a.SHA512, h)
		}
	}
	n, err := normalizeAndroidApp(&a)
	if err != nil {
		return Field{}, err
	}
	return sealAndroidApp(Field{ID: f.ID, Kind: FieldAndroidApp, Label: f.Label, AndroidApp: n}), nil
}

// ReplaceField re-seals item rec with the app link of the same ID replaced by nf.
// Only an app link can replace an app link.
func (v *Vault) ReplaceField(device string, rec *Record, nf Field) (SealedRecord, error) {
	if err := editable(rec, RecordItem); err != nil {
		return SealedRecord{}, err
	}
	if nf.AndroidApp == nil || nf.raw == nil {
		return SealedRecord{}, errBadAndroidApp
	}
	out := *rec.Item
	out.Fields = slices.Clone(rec.Item.Fields)
	found := false
	for i := range out.Fields {
		if out.Fields[i].ID == nf.ID && nf.ID != "" && out.Fields[i].AndroidApp != nil {
			out.Fields[i] = nf
			found = true
		}
	}
	if !found {
		return SealedRecord{}, ErrNotFound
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

// AddFieldToItem re-seals item rec with nf (a new app link) appended.
func (v *Vault) AddFieldToItem(device string, rec *Record, nf Field) (SealedRecord, error) {
	if err := editable(rec, RecordItem); err != nil {
		return SealedRecord{}, err
	}
	if nf.AndroidApp == nil || nf.raw == nil {
		return SealedRecord{}, errBadAndroidApp
	}
	out := *rec.Item
	out.Fields = append(slices.Clone(rec.Item.Fields), nf)
	if err := validateItem(&out); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(&out)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, pt, false)
}
