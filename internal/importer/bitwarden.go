package importer

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Bitwarden JSON export, from Bitwarden's published format. Unknown keys are
// allowed (Bitwarden adds keys over time); duplicate keys and deep nesting are
// refused by checkJSON first.

type bwFile struct {
	Encrypted         *bool            `json:"encrypted"`
	PasswordProtected *bool            `json:"passwordProtected"`
	Folders           []bwFolder       `json:"folders"`
	Items             *[]bwItem        `json:"items"`
	Collections       *json.RawMessage `json:"collections"`

	// Password-protected wrapper.
	Salt             string `json:"salt"`
	KDFType          *int   `json:"kdfType"`
	KDFIterations    *int   `json:"kdfIterations"`
	KDFMemory        *int   `json:"kdfMemory"`
	KDFParallelism   *int   `json:"kdfParallelism"`
	EncKeyValidation string `json:"encKeyValidation_DO_NOT_EDIT"`
	Data             string `json:"data"`
}

type bwFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Bitwarden cipher types.
const (
	bwLogin      = 1
	bwSecureNote = 2
	bwCard       = 3
	bwIdentity   = 4
	bwSSHKey     = 5
	// 6 bank account, 7 driver's license, 8 passport: no matching kind, skipped.
)

// Bitwarden custom field types.
const (
	bwFieldText    = 0
	bwFieldHidden  = 1
	bwFieldBoolean = 2
	bwFieldLinked  = 3
)

type bwItem struct {
	Type         int              `json:"type"`
	FolderID     *string          `json:"folderId"`
	Name         string           `json:"name"`
	Notes        string           `json:"notes"`
	Fields       []bwField        `json:"fields"`
	Login        *bwLoginData     `json:"login"`
	Card         *bwCardData      `json:"card"`
	SSHKey       *bwSSHKeyData    `json:"sshKey"`
	CreationDate string           `json:"creationDate"`
	Attachments  *json.RawMessage `json:"attachments"` // not in Bitwarden's export model; counted if present
}

type bwLoginData struct {
	URIs             []bwURI          `json:"uris"`
	Username         string           `json:"username"`
	Password         string           `json:"password"`
	TOTP             string           `json:"totp"`
	FIDO2Credentials *json.RawMessage `json:"fido2Credentials"`
}

type bwURI struct {
	URI string `json:"uri"`
}

type bwCardData struct {
	CardholderName string `json:"cardholderName"`
	Brand          string `json:"brand"`
	Number         string `json:"number"`
	ExpMonth       string `json:"expMonth"`
	ExpYear        string `json:"expYear"`
	Code           string `json:"code"`
}

type bwSSHKeyData struct {
	PrivateKey string `json:"privateKey"`
	PublicKey  string `json:"publicKey"`
}

type bwField struct {
	Name  string  `json:"name"`
	Value *string `json:"value"`
	Type  int     `json:"type"`
}

// parseBitwarden reads a plain or password-protected export. A protected file
// without a password returns needsPassword and nothing else.
func parseBitwarden(data []byte, password []byte) (*parsed, error) {
	f, err := decodeBitwarden(data)
	if err != nil {
		return nil, err
	}
	if f.Encrypted != nil && *f.Encrypted {
		if f.PasswordProtected == nil || !*f.PasswordProtected {
			return nil, ErrRestricted // encrypted with the Bitwarden account key
		}
		if len(password) == 0 {
			return &parsed{protected: true, needsPassword: true}, nil
		}
		plain, err := openProtected(f, password)
		if err != nil {
			return nil, err
		}
		defer crypto.Wipe(plain)
		if int64(len(plain)) > maxFileBytes {
			return nil, ErrFileTooLarge
		}
		inner, err := decodeBitwarden(plain)
		if err != nil {
			return nil, err
		}
		if inner.Encrypted == nil || *inner.Encrypted {
			return nil, formatErr(FormatBitwarden) // the payload must be a plain export
		}
		p, err := bitwardenEntries(inner)
		if p != nil {
			p.protected = true
		}
		return p, err
	}
	return bitwardenEntries(f)
}

func decodeBitwarden(data []byte) (*bwFile, error) {
	if err := checkJSON(data); err != nil {
		if ve, ok := err.(*vault.Error); ok { //nolint:errorlint // checkJSON returns limit errors unwrapped
			return nil, ve
		}
		return nil, formatErr(FormatBitwarden)
	}
	var f bwFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, formatErr(FormatBitwarden)
	}
	if f.Encrypted == nil {
		return nil, formatErr(FormatBitwarden)
	}
	if !*f.Encrypted && f.Items == nil {
		return nil, formatErr(FormatBitwarden)
	}
	return &f, nil
}

func bitwardenEntries(f *bwFile) (*parsed, error) {
	items := *f.Items
	if len(items)+len(f.Folders) > maxEntries {
		return nil, ErrTooManyEntries
	}
	p := &parsed{}
	for _, fo := range f.Folders {
		p.folders = append(p.folders, srcFolder{key: fo.ID, name: fo.Name})
	}
	for i := range items {
		it := &items[i]
		row := i + 1
		d := &draft{row: row, name: it.Name, created: bwTime(it.CreationDate)}
		if it.FolderID != nil {
			d.folderKey = *it.FolderID
		}
		if it.Attachments != nil {
			var a []json.RawMessage
			if json.Unmarshal(*it.Attachments, &a) == nil {
				p.notImported.Attachments += len(a)
			}
		}
		switch it.Type {
		case bwLogin:
			d.cat = catLogin
			if l := it.Login; l != nil {
				d.addIdent("", l.Username)
				for _, u := range l.URIs {
					d.addURL(u.URI)
				}
				d.addPassword(l.Password)
				d.addTOTP(l.TOTP)
				if l.FIDO2Credentials != nil {
					var c []json.RawMessage
					if json.Unmarshal(*l.FIDO2Credentials, &c) == nil {
						p.notImported.Passkeys += len(c)
					}
				}
			}
		case bwSecureNote:
			d.cat = catNote
		case bwCard:
			d.cat = catCard
			if c := it.Card; c != nil {
				d.addText(labelCardType, c.Brand, false)
				d.addOther(vault.FieldPassword, labelCardNumber, c.Number)
				d.addText(labelCardExpiry, cardExpiry(c.ExpMonth, c.ExpYear), false)
				d.addOther(vault.FieldPIN, labelCardCode, c.Code)
				d.addText(labelCardHolder, c.CardholderName, false)
			}
		case bwSSHKey:
			d.cat = catSSHKey
			if k := it.SSHKey; k != nil {
				if !blank(k.PrivateKey) {
					d.others = append(d.others, vault.Field{Kind: vault.FieldKey, Label: labelPrivateKey,
						Key: &vault.KeyValue{Value: k.PrivateKey}})
				}
				d.addText(labelPublicKey, k.PublicKey, false)
			}
		case bwIdentity:
			p.notImported.Identities++
			p.skip(row, skipIdentity)
			continue
		default:
			p.notImported.Other++
			p.skip(row, skipOtherType)
			continue
		}
		for _, fl := range it.Fields {
			if fl.Value == nil {
				continue // linked fields (type 3) have no value of their own
			}
			switch fl.Type {
			case bwFieldText, bwFieldBoolean:
				d.addText(fl.Name, *fl.Value, false)
			case bwFieldHidden:
				d.addText(fl.Name, *fl.Value, true) // the source's hidden flag is kept
			case bwFieldLinked:
			default:
				d.addText(fl.Name, *fl.Value, true) // unknown field type: hidden to be safe
			}
		}
		d.addNote(it.Notes)
		p.add(d)
	}
	return p, nil
}

// cardExpiry turns Bitwarden's expMonth and expYear into "MM/YY". Parts that
// don't fit are kept as typed.
func cardExpiry(m, y string) string {
	m, y = strings.TrimSpace(m), strings.TrimSpace(y)
	if m == "" && y == "" {
		return ""
	}
	if len(m) == 1 {
		m = "0" + m
	}
	if len(y) == 4 {
		y = y[2:]
	}
	return m + "/" + y
}

func bwTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return t
}
