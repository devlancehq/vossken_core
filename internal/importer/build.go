package importer

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/credentials"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// category counts an entry in the preview ("212 logins, 8 cards, 3 notes").
type category int

const (
	catLogin category = iota
	catNote
	catCard
	catSSHKey
)

// draft is one source entry before it becomes an item. Values are grouped so
// every format gets the same field order: Username / Email, Website(s),
// Password, 2FA code, other fields in source order, Note.
type draft struct {
	row       int // CSV: spreadsheet row; JSON: entry number (1-based)
	cat       category
	name      string
	idents    []ident
	urls      []string
	passwords []string
	totps     []string
	others    []vault.Field
	notes     []string
	passkeys  []vault.Field
	created   time.Time
	folderKey string // Bitwarden folder ID ("" = the import folder)
}

type ident struct {
	kind  string // FieldUsername, FieldEmail, or "" to decide by the email rule
	value string
}

// Labels of the fields the importer creates.
const (
	labelUsername   = "Username"
	labelEmail      = "Email"
	labelWebsite    = "Website"
	labelAndroidApp = "Android app"
	labelPassword   = "Password"
	labelTOTP       = "2FA code"
	labelTOTPBad    = "2FA (couldn't read)"
	labelNote       = "Note"
	labelCardType   = "Card type"
	labelCardNumber = "Card number"
	labelCardExpiry = "Expiry"
	labelCardCode   = "CVV"
	labelCardHolder = "Name on card"
	labelPrivateKey = "Private key"
	labelPublicKey  = "Public key"
	labelCardPIN    = "PIN"
	labelNetwork    = "Network"
	labelAPIKey     = "API key"
	labelPasskey    = "Passkey"
	labelField      = "Field"
	untitled        = "Untitled"
)

// Warning codes. Stable; the app translates them.
const (
	warnTOTPUnreadable = "totpUnreadable" // kept as a hidden Text field
)

// Skip reasons. Stable; the app translates them.
const (
	skipEmpty     = "empty"     // no values at all
	skipColumns   = "columns"   // more columns than the header
	skipIdentity  = "identity"  // Bitwarden identity: no matching kind
	skipOtherType = "otherType" // other types
	skipPasskey   = "passkey"   // a passkey Vossken can't use
)

func blank(s string) bool { return strings.TrimSpace(s) == "" }

func (d *draft) addIdent(kind, v string) {
	if !blank(v) {
		d.idents = append(d.idents, ident{kind: kind, value: v})
	}
}

func (d *draft) addURL(v string) {
	if !blank(v) {
		d.urls = append(d.urls, v)
	}
}

func (d *draft) addPassword(v string) {
	if !blank(v) {
		d.passwords = append(d.passwords, v)
	}
}

func (d *draft) addTOTP(v string) {
	if !blank(v) {
		d.totps = append(d.totps, v)
	}
}

func (d *draft) addNote(v string) {
	if !blank(v) {
		d.notes = append(d.notes, v)
	}
}

func (d *draft) addText(label, v string, hidden bool) {
	if blank(v) {
		return
	}
	if blank(label) {
		label = labelField
	}
	d.others = append(d.others, vault.Field{Kind: vault.FieldText, Label: label, Value: v, Hidden: hidden})
}

// addOther adds a field of a string kind that is always hidden.
func (d *draft) addOther(kind, label, v string) {
	if !blank(v) {
		d.others = append(d.others, vault.Field{Kind: kind, Label: label, Value: v, Hidden: true})
	}
}

// looksLikeEmail: one "@" and a dot after it.
func looksLikeEmail(v string) bool {
	v = strings.TrimSpace(v)
	at := strings.IndexByte(v, '@')
	return at > 0 && strings.Count(v, "@") == 1 && strings.Contains(v[at+1:], ".") &&
		!strings.ContainsAny(v, " \t")
}

// androidFacet reads Google Password Manager's app login
// "android://<hash>@<package>/", where <hash> is the base64 SHA-512 or SHA-256 of
// the signing certificate. Anything else returns false and stays a Website or
// Text field.
func androidFacet(v string) (*vault.AndroidAppValue, bool) {
	v = strings.TrimSpace(v)
	const scheme = "android://"
	if len(v) <= len(scheme) || !strings.EqualFold(v[:len(scheme)], scheme) {
		return nil, false
	}
	rest := strings.TrimSuffix(v[len(scheme):], "/")
	at := strings.LastIndexByte(rest, '@')
	if at <= 0 {
		return nil, false
	}
	hash, pkg := rest[:at], rest[at+1:]
	if !vault.ValidAndroidPackage(pkg) {
		return nil, false
	}
	raw := strings.TrimRight(hash, "=")
	var b []byte
	var err error
	if strings.ContainsAny(raw, "-_") {
		b, err = base64.RawURLEncoding.DecodeString(raw)
	} else {
		b, err = base64.RawStdEncoding.DecodeString(raw)
	}
	if err != nil {
		return nil, false
	}
	a := &vault.AndroidAppValue{Package: pkg, SHA256: []string{}, SHA512: []string{}}
	switch len(b) {
	case 32:
		a.SHA256 = []string{hex.EncodeToString(b)}
	case 64:
		a.SHA512 = []string{hex.EncodeToString(b)}
	default:
		return nil, false
	}
	return a, true
}

// looksLikeURL: "scheme://host…" or a bare web address. Kept as given.
func looksLikeURL(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " \t\r\n") {
		return false
	}
	if strings.Contains(v, "://") {
		u, err := url.Parse(v)
		return err == nil && u.Scheme != "" && u.Host != ""
	}
	_, ok := credentials.SiteOfWebsite(v)
	return ok
}

// fields builds the item's fields in the fixed order and returns the entry's warnings.
func (d *draft) fields() ([]vault.Field, []string) {
	var fs []vault.Field
	var warns []string
	for _, pk := range d.passkeys { // like a passkey saved in Vossken: with its site and user name
		if len(d.idents) == 0 {
			d.addIdent("", pk.Passkey.UserName)
		}
		if len(d.urls) == 0 {
			d.addURL("https://" + pk.Passkey.RPID)
		}
	}
	for _, id := range d.idents {
		k := id.kind
		if k == "" {
			k = vault.FieldUsername
			if looksLikeEmail(id.value) {
				k = vault.FieldEmail
			}
		}
		label := labelUsername
		if k == vault.FieldEmail {
			label = labelEmail
		}
		fs = append(fs, vault.Field{Kind: k, Label: label, Value: id.value})
	}
	for _, u := range d.urls {
		if app, ok := androidFacet(u); ok { // Google's app login becomes an Android app link
			fs = append(fs, vault.Field{Kind: vault.FieldAndroidApp, Label: labelAndroidApp, AndroidApp: app})
			continue
		}
		k := vault.FieldURL
		if !looksLikeURL(u) {
			k = vault.FieldText // non-URL text becomes a Text field
		}
		fs = append(fs, vault.Field{Kind: k, Label: labelWebsite, Value: u})
	}
	for _, p := range d.passwords {
		fs = append(fs, vault.Field{Kind: vault.FieldPassword, Label: labelPassword, Value: p, Hidden: true})
	}
	for _, t := range d.totps {
		tv, err := vault.ParseTOTPInput(t)
		if err != nil {
			// Never dropped silently: hidden Text field plus a warning.
			fs = append(fs, vault.Field{Kind: vault.FieldText, Label: labelTOTPBad, Value: t, Hidden: true})
			warns = append(warns, warnTOTPUnreadable)
			continue
		}
		fs = append(fs, vault.Field{Kind: vault.FieldTOTP, Label: labelTOTP, TOTP: tv})
	}
	fs = append(fs, d.others...)
	for _, n := range d.notes {
		fs = append(fs, vault.Field{Kind: vault.FieldNote, Label: labelNote, Value: n})
	}
	return fs, warns
}

// itemName: the source title, else the first URL's domain, else "Untitled".
func (d *draft) itemName() string {
	if n := strings.TrimSpace(d.name); n != "" {
		return n
	}
	for _, u := range d.urls {
		if s, ok := credentials.SiteOfWebsite(u); ok {
			return s.Domain
		}
	}
	for _, u := range d.urls {
		if app, ok := androidFacet(u); ok {
			return app.Package
		}
	}
	return untitled
}

func (d *draft) empty() bool {
	return blank(d.name) && len(d.idents) == 0 && len(d.urls) == 0 && len(d.passwords) == 0 &&
		len(d.totps) == 0 && len(d.passkeys) == 0 && len(d.others) == 0 && len(d.notes) == 0
}
