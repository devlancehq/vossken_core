package importer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/passkey"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Data another app sends through the system, in the FIDO Alliance's Credential
// Exchange Format (CXF) 1.0. Unknown keys and types are allowed; checkJSON
// refuses duplicate keys and deep nesting first.

type cxfFile struct {
	Version struct {
		Major int `json:"major"`
	} `json:"version"`
	ExporterName string        `json:"exporterDisplayName"`
	Accounts     *[]cxfAccount `json:"accounts"`
}

type cxfAccount struct {
	Collections []cxfCollection `json:"collections"`
	Items       []cxfItem       `json:"items"`
}

type cxfCollection struct {
	Title          string          `json:"title"`
	Items          []cxfLinkedItem `json:"items"`
	SubCollections []cxfCollection `json:"subCollections"`
}

type cxfLinkedItem struct {
	Item string `json:"item"`
}

type cxfItem struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	CreationAt  *float64          `json:"creationAt"` // seconds; Apple sends fractions
	Scope       *cxfScope         `json:"scope"`
	Credentials []json.RawMessage `json:"credentials"`
}

type cxfScope struct {
	URLs        []string     `json:"urls"`
	AndroidApps []cxfAndroid `json:"androidApps"`
}

type cxfAndroid struct {
	BundleID    string `json:"bundleId"`
	Certificate *struct {
		Fingerprint string `json:"fingerprint"`
	} `json:"certificate"`
}

// cxfField is an editable field. A plain string is accepted too.
type cxfField struct {
	Type  string
	Value string
	Label string
}

func (f *cxfField) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		return json.Unmarshal(b, &f.Value)
	}
	var o struct {
		FieldType string `json:"fieldType"`
		Value     string `json:"value"`
		Label     string `json:"label"`
	}
	if err := json.Unmarshal(b, &o); err != nil {
		return err
	}
	f.Type, f.Value, f.Label = o.FieldType, o.Value, o.Label
	return nil
}

const (
	cxfConcealed    = "concealed-string"
	maxAppNameBytes = 64
)

func parseReceived(data []byte) (*parsed, error) {
	if err := checkJSON(data); err != nil {
		if ve, ok := err.(*vault.Error); ok { //nolint:errorlint // checkJSON returns limit errors unwrapped
			return nil, ve
		}
		return nil, formatErr(FormatReceived)
	}
	var f cxfFile
	if err := json.Unmarshal(data, &f); err != nil || f.Accounts == nil || f.Version.Major > 1 {
		return nil, formatErr(FormatReceived)
	}
	p := &parsed{app: truncateUTF8(strings.Join(strings.Fields(f.ExporterName), " "), maxAppNameBytes)}
	entries := 0
	for a, acc := range *f.Accounts {
		folderOf := map[string]string{}
		p.addCollections(acc.Collections, strconv.Itoa(a), "", folderOf)
		entries += len(acc.Items)
		if entries+len(p.folders) > maxEntries {
			return nil, ErrTooManyEntries
		}
		for i := range acc.Items {
			p.addReceived(&acc.Items[i], entries-len(acc.Items)+i+1, folderOf)
		}
	}
	return p, nil
}

// addCollections turns collections into folders, nested ones as "Work / Servers".
// An item in several collections goes into the first.
func (p *parsed) addCollections(cs []cxfCollection, key, parent string, folderOf map[string]string) {
	for i, c := range cs {
		k, name := key+"/"+strconv.Itoa(i), c.Title
		if parent != "" {
			name = parent + " / " + name
		}
		if len(c.Items) > 0 {
			p.folders = append(p.folders, srcFolder{key: k, name: name})
		}
		for _, it := range c.Items {
			if _, ok := folderOf[it.Item]; !ok {
				folderOf[it.Item] = k
			}
		}
		p.addCollections(c.SubCollections, k, name, folderOf)
	}
}

// addReceived adds one item. Its credentials (login, code, passkey…) belong together.
func (p *parsed) addReceived(it *cxfItem, row int, folderOf map[string]string) {
	d := &draft{row: row, name: it.Title, folderKey: folderOf[it.ID]}
	if s := it.CreationAt; s != nil && *s > 0 && *s < 1<<40 {
		d.created = time.Unix(int64(math.Floor(*s)), 0)
	}
	if s := it.Scope; s != nil {
		for _, u := range s.URLs {
			d.addURL(u)
		}
		for _, a := range s.AndroidApps {
			if a.Certificate != nil {
				d.addURL("android://" + a.Certificate.Fingerprint + "@" + a.BundleID + "/")
			} else {
				d.addText(labelAndroidApp, a.BundleID, false)
			}
		}
	}
	found, skipReason := map[category]bool{}, ""
	for _, raw := range it.Credentials {
		cat, reason, err := p.addCredential(d, raw)
		if err != nil { // one unreadable credential doesn't refuse the others
			p.notImported.Other++
			reason = skipOtherType
		}
		if reason == "" {
			found[cat] = true
		} else if reason != reasonIgnore {
			skipReason = reason
		}
	}
	if len(found) == 0 && skipReason != "" {
		p.skip(row, skipReason)
		return
	}
	d.cat = catNote
	for _, c := range []category{catLogin, catCard, catSSHKey} {
		if found[c] {
			d.cat = c
			break
		}
	}
	p.add(d)
}

const reasonIgnore = "-" // nothing to import and nothing lost

// addCredential adds one credential to d. reason is set if it can't be imported.
func (p *parsed) addCredential(d *draft, raw json.RawMessage) (cat category, reason string, err error) {
	var c struct {
		Type string `json:"type"`

		Username cxfField `json:"username"` // basic-auth, api-key
		Password cxfField `json:"password"` // basic-auth, generated-password

		Content cxfField `json:"content"` // note

		Number             cxfField `json:"number"` // credit-card
		FullName           cxfField `json:"fullName"`
		CardType           cxfField `json:"cardType"`
		VerificationNumber cxfField `json:"verificationNumber"`
		PIN                cxfField `json:"pin"`
		ExpiryDate         cxfField `json:"expiryDate"`

		Fields []cxfField `json:"fields"` // custom-fields

		PrivateKey string `json:"privateKey"` // ssh-key

		SSID       cxfField `json:"ssid"` // wifi
		Passphrase cxfField `json:"passphrase"`
	}
	var kind struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &kind); err != nil {
		return 0, "", err
	}
	switch kind.Type {
	case "passkey":
		return catLogin, p.addPasskey(d, raw), nil
	case "totp":
		return catLogin, "", d.addReceivedTOTP(raw)
	case "api-key":
		return catLogin, "", d.addAPIKey(raw)
	case "basic-auth", "generated-password", "note", "credit-card", "custom-fields", "ssh-key", "wifi":
		if err := json.Unmarshal(raw, &c); err != nil {
			return 0, "", err
		}
	case "item-reference":
		return 0, reasonIgnore, nil
	case "file":
		p.notImported.Attachments++
		return 0, skipOtherType, nil
	case "address", "person-name", "passport", "drivers-license", "identity-document":
		p.notImported.Identities++
		return 0, skipIdentity, nil
	default:
		p.notImported.Other++
		return 0, skipOtherType, nil
	}
	switch kind.Type {
	case "basic-auth":
		d.addIdent("", c.Username.Value)
		d.addPassword(c.Password.Value)
		return catLogin, "", nil
	case "generated-password":
		d.addPassword(c.Password.Value)
		return catLogin, "", nil
	case "note":
		d.addNote(c.Content.Value)
		return catNote, "", nil
	case "credit-card":
		d.addText(labelCardType, c.CardType.Value, false)
		d.addOther(vault.FieldPassword, labelCardNumber, c.Number.Value)
		d.addText(labelCardExpiry, yearMonth(c.ExpiryDate.Value), false)
		d.addOther(vault.FieldPIN, labelCardCode, c.VerificationNumber.Value)
		d.addOther(vault.FieldPIN, labelCardPIN, c.PIN.Value)
		d.addText(labelCardHolder, c.FullName.Value, false)
		return catCard, "", nil
	case "custom-fields":
		for _, f := range c.Fields {
			d.addText(f.Label, f.Value, f.Type == cxfConcealed)
		}
		return catNote, "", nil
	case "wifi":
		d.addText(labelNetwork, c.SSID.Value, false)
		d.addPassword(c.Passphrase.Value)
		return catLogin, "", nil
	}
	// ssh-key: PKCS#8 DER.
	der, err := decodeBase64(c.PrivateKey)
	if err != nil {
		return 0, "", err
	}
	defer crypto.Wipe(der)
	d.addKey(labelPrivateKey, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})))
	return catSSHKey, "", nil
}

func (d *draft) addKey(label, v string) {
	if !blank(v) {
		d.others = append(d.others, vault.Field{Kind: vault.FieldKey, Label: label, Key: &vault.KeyValue{Value: v}})
	}
}

func (d *draft) addAPIKey(raw json.RawMessage) error {
	var c struct {
		Key      cxfField `json:"key"`
		Username cxfField `json:"username"`
		URL      cxfField `json:"url"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	d.addIdent("", c.Username.Value)
	d.addURL(c.URL.Value)
	d.addKey(labelAPIKey, c.Key.Value)
	return nil
}

func (d *draft) addReceivedTOTP(raw json.RawMessage) error {
	var c struct {
		Secret    string  `json:"secret"`
		Period    float64 `json:"period"`
		Digits    float64 `json:"digits"`
		Algorithm string  `json:"algorithm"`
		Username  string  `json:"username"`
		Issuer    string  `json:"issuer"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	q := url.Values{"secret": {c.Secret}}
	if c.Algorithm != "" {
		q.Set("algorithm", c.Algorithm)
	}
	if c.Period != 0 {
		q.Set("period", strconv.FormatFloat(c.Period, 'f', -1, 64))
	}
	if c.Digits != 0 {
		q.Set("digits", strconv.FormatFloat(c.Digits, 'f', -1, 64))
	}
	if c.Issuer != "" {
		q.Set("issuer", c.Issuer)
	}
	if !blank(c.Secret) {
		u := url.URL{Scheme: "otpauth", Host: "totp", Path: "/" + c.Username, RawQuery: q.Encode()}
		d.addTOTP(u.String())
	}
	return nil
}

// addPasskey keeps a passkey Vossken can sign with. Others are counted, and the
// reason is returned.
func (p *parsed) addPasskey(d *draft, raw json.RawMessage) string {
	var c struct {
		CredentialID    string          `json:"credentialId"`
		RPID            string          `json:"rpId"`
		UserName        string          `json:"username"`
		UserDisplayName string          `json:"userDisplayName"`
		UserHandle      string          `json:"userHandle"`
		Key             json.RawMessage `json:"key"`
	}
	refuse := func() string {
		p.notImported.Passkeys++
		return skipPasskey
	}
	if json.Unmarshal(raw, &c) != nil {
		return refuse()
	}
	defer crypto.Wipe(c.Key)
	id, errID := decodeBase64(c.CredentialID)
	handle, errHandle := decodeBase64(c.UserHandle)
	// Apple writes "/" as "\/".
	key, errKey := decodeBase64(strings.ReplaceAll(string(bytes.Trim(c.Key, `"`)), `\/`, "/"))
	defer crypto.Wipe(key)
	if errID != nil || errHandle != nil || errKey != nil || passkey.CheckKey(key) != nil {
		return refuse()
	}
	f, err := vault.NewPasskeyField(labelPasskey, vault.NewPasskey{CredentialID: id, RPID: c.RPID,
		UserHandle: handle, UserName: c.UserName, UserDisplayName: c.UserDisplayName, PrivateKey: key})
	if err != nil {
		return refuse()
	}
	d.passkeys = append(d.passkeys, f)
	return ""
}

// decodeBase64 accepts both alphabets, with or without padding: exporters differ.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// yearMonth turns "2028-04" into "04/28". Anything else is kept.
func yearMonth(s string) string {
	t, err := time.Parse("2006-01", strings.TrimSpace(s))
	if err != nil {
		return s
	}
	return t.Format("01/06")
}
