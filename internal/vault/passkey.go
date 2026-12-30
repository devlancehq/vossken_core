package vault

import (
	"encoding/base64"
	"encoding/json"

	"github.com/devlancehq/vossken_core/internal/passkey"
)

// PasskeyInfo is the safe part of a passkey field. The stored value is
// {v:1, credentialId, rpId, userHandle, userName, userDisplayName, alg:-7,
// privateKey (base64 PKCS#8 P-256), createdAt, ext:{prfSecret}}. prfSecret (base64,
// 32 bytes) is missing in passkeys from version 1.0 and in imported ones. Other
// keys in ext come from a newer version and are ignored.
//
// Passkeys are never copied, edited or duplicated; only the rpId and user names
// can be revealed. No API returns the private key or the PRF secret: decoding only
// checks them and then drops them. The field's original bytes are written back
// unchanged. An unknown "v" makes it an unknown field.
type PasskeyInfo struct {
	CredentialID    string
	RPID            string
	UserHandle      string
	UserName        string
	UserDisplayName string
	Alg             int
	CreatedAt       string
	HasPRF          bool // it can make keys for the site (WebAuthn PRF)
}

func decodePasskey(v json.RawMessage) (*PasskeyInfo, error) {
	p := &PasskeyInfo{}
	version := 0
	err := strictObject(v,
		[]string{"v", "credentialId", "rpId", "userHandle", "userName", "userDisplayName", "alg", "privateKey", "createdAt", "ext"},
		nil,
		func(k string, val json.RawMessage) (err error) {
			switch k {
			case "v":
				version, err = decodeInt(val)
			case "credentialId":
				p.CredentialID, err = decodeB64URL(val)
			case "rpId":
				p.RPID, err = decodeString(val)
			case "userHandle":
				p.UserHandle, err = decodeB64URL(val)
			case "userName":
				p.UserName, err = decodeString(val)
			case "userDisplayName":
				p.UserDisplayName, err = decodeString(val)
			case "alg":
				p.Alg, err = decodeInt(val)
			case "privateKey":
				err = checkB64Secret(val) // checked, never kept
			case "createdAt":
				p.CreatedAt, err = decodeString(val)
			case "ext":
				p.HasPRF, err = decodePasskeyExt(val)
			}
			return err
		})
	if err != nil || version != 1 || p.Alg != -7 || p.RPID == "" || p.CredentialID == "" {
		return nil, errUnsupported
	}
	return p, nil
}

// decodePasskeyExt reports whether ext has a valid PRF secret. A broken one makes the
// passkey unusable: ignoring it could lock the user out of data without a word.
func decodePasskeyExt(v json.RawMessage) (bool, error) {
	ms, ok := parseObject(v)
	if !ok {
		return false, errUnsupported
	}
	has := false
	for _, m := range ms {
		if m.key != "prfSecret" {
			continue
		}
		s, err := decodeString(m.value)
		if err != nil {
			return false, errUnsupported
		}
		b, err := base64.StdEncoding.Strict().DecodeString(s)
		clear(b)
		if err != nil || len(b) != passkey.PRFSecretSize {
			return false, errUnsupported
		}
		has = true
	}
	return has, nil
}

func decodeB64URL(v json.RawMessage) (string, error) {
	s, err := decodeString(v)
	if err != nil {
		return "", err
	}
	if _, err := base64.RawURLEncoding.DecodeString(s); err != nil {
		return "", errUnsupported
	}
	return s, nil
}

// checkB64Secret checks that v is non-empty standard base64 and wipes the decoded bytes.
func checkB64Secret(v json.RawMessage) error {
	s, err := decodeString(v)
	if err != nil || s == "" {
		return errUnsupported
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	clear(b)
	if err != nil {
		return errUnsupported
	}
	return nil
}
