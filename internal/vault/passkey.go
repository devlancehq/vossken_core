package vault

import (
	"encoding/base64"
	"encoding/json"
)

// PasskeyInfo is the safe part of a passkey field. The stored value is
// {v:1, credentialId, rpId, userHandle, userName, userDisplayName, alg:-7,
// privateKey (base64 PKCS#8 P-256), createdAt, ext:{}}.
//
// Passkeys are never copied, edited or duplicated; only the rpId and user names
// can be revealed. No API returns the private key: decoding only checks it and
// then drops it. The field's original
// bytes are written back unchanged. An unknown "v" makes it an unknown field.
type PasskeyInfo struct {
	CredentialID    string
	RPID            string
	UserHandle      string
	UserName        string
	UserDisplayName string
	Alg             int
	CreatedAt       string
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
				if len(val) == 0 || val[0] != '{' {
					err = errUnsupported
				}
			}
			return err
		})
	if err != nil || version != 1 || p.Alg != -7 || p.RPID == "" || p.CredentialID == "" {
		return nil, errUnsupported
	}
	return p, nil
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
