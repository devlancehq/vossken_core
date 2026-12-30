package passkey

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
)

// Request options as Android's Credential Manager passes them. Only the needed
// parts are read, with strict types; other keys are ignored. Anything malformed
// is ErrBadInput and nothing is signed. Apple fills CreateRequest and GetRequest
// directly.

const maxOptionsBytes = 64 << 10

// CreateRequest is what Create needs from a registration request.
type CreateRequest struct {
	RPID               string // "" = the caller's origin host
	UserHandle         []byte // 1..64 bytes
	UserName           string
	UserDisplayName    string
	ExcludeCredentials [][]byte
	PRF                *PRFRequest // nil = not asked for
}

// GetRequest is what an assertion needs.
type GetRequest struct {
	RPID             string // "" = the caller's origin host
	AllowCredentials [][]byte
	PRF              *PRFRequest // nil = not asked for
}

type extensions struct {
	PRF json.RawMessage `json:"prf"`
}

type credDescriptor struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

// ParseCreationOptions reads PublicKeyCredentialCreationOptionsJSON.
func ParseCreationOptions(b []byte) (*CreateRequest, error) {
	var o struct {
		RP *struct {
			ID   *string `json:"id"`
			Name string  `json:"name"`
		} `json:"rp"`
		User *struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			DisplayName string `json:"displayName"`
		} `json:"user"`
		Challenge        string `json:"challenge"`
		PubKeyCredParams []struct {
			Type string `json:"type"`
			Alg  int    `json:"alg"`
		} `json:"pubKeyCredParams"`
		ExcludeCredentials []credDescriptor `json:"excludeCredentials"`
		Extensions         extensions       `json:"extensions"`
	}
	if err := decodeOptions(b, &o); err != nil {
		return nil, err
	}
	if o.RP == nil || o.User == nil || o.Challenge == "" {
		return nil, ErrBadInput
	}
	if _, err := b64url(o.Challenge); err != nil {
		return nil, ErrBadInput
	}
	uh, err := b64url(o.User.ID)
	if err != nil || len(uh) == 0 || len(uh) > 64 {
		return nil, ErrBadInput
	}
	// An empty list means "ES256 or RS256"; otherwise ES256 must be offered.
	if len(o.PubKeyCredParams) > 0 {
		ok := false
		for _, p := range o.PubKeyCredParams {
			if p.Type == "public-key" && p.Alg == AlgES256 {
				ok = true
			}
		}
		if !ok {
			return nil, ErrNotSupported
		}
	}
	ex, err := descriptorIDs(o.ExcludeCredentials)
	if err != nil {
		return nil, err
	}
	prf, err := ParsePRF(o.Extensions.PRF, true)
	if err != nil {
		return nil, err
	}
	r := &CreateRequest{UserHandle: uh, UserName: o.User.Name, UserDisplayName: o.User.DisplayName,
		ExcludeCredentials: ex, PRF: prf}
	if o.RP.ID != nil {
		if *o.RP.ID == "" {
			return nil, ErrBadInput
		}
		r.RPID = *o.RP.ID
	}
	return r, nil
}

// ParseRequestOptions reads PublicKeyCredentialRequestOptionsJSON.
func ParseRequestOptions(b []byte) (*GetRequest, error) {
	var o struct {
		Challenge        string           `json:"challenge"`
		RPID             *string          `json:"rpId"`
		AllowCredentials []credDescriptor `json:"allowCredentials"`
		Extensions       extensions       `json:"extensions"`
	}
	if err := decodeOptions(b, &o); err != nil {
		return nil, err
	}
	if o.Challenge == "" {
		return nil, ErrBadInput
	}
	if _, err := b64url(o.Challenge); err != nil {
		return nil, ErrBadInput
	}
	allow, err := descriptorIDs(o.AllowCredentials)
	if err != nil {
		return nil, err
	}
	prf, err := ParsePRF(o.Extensions.PRF, false)
	if err != nil {
		return nil, err
	}
	r := &GetRequest{AllowCredentials: allow, PRF: prf}
	if o.RPID != nil {
		if *o.RPID == "" {
			return nil, ErrBadInput
		}
		r.RPID = *o.RPID
	}
	return r, nil
}

func decodeOptions(b []byte, v any) error {
	if len(b) == 0 || len(b) > maxOptionsBytes {
		return ErrBadInput
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if dec.Decode(v) != nil || dec.More() {
		return ErrBadInput
	}
	return nil
}

func descriptorIDs(ds []credDescriptor) ([][]byte, error) {
	if len(ds) > 1000 {
		return nil, ErrBadInput
	}
	out := make([][]byte, 0, len(ds))
	for _, d := range ds {
		if d.Type != "" && d.Type != "public-key" {
			continue // other credential types are not ours
		}
		id, err := b64url(d.ID)
		if err != nil || len(id) == 0 || len(id) > 1023 {
			return nil, ErrBadInput
		}
		out = append(out, id)
	}
	return out, nil
}

// b64url decodes base64url with or without padding.
func b64url(s string) ([]byte, error) {
	return base64.RawURLEncoding.Strict().DecodeString(strings.TrimRight(s, "="))
}

// EncodeID is the unpadded base64url form used in every JSON output.
func EncodeID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// placeholderClientData: Android expects a placeholder clientDataJSON when the
// browser only sent its hash; the browser fills in the real one.
var placeholderClientData = EncodeID([]byte("{}"))

// RegistrationResponseJSON builds the RegistrationResponseJSON Android expects.
// prf is nil if the site didn't ask for it.
func RegistrationResponseJSON(c *Created, prf *PRFResult) ([]byte, error) {
	id := EncodeID(c.CredentialID)
	ext := map[string]any{"credProps": map[string]any{"rk": true}}
	if prf != nil {
		ext["prf"] = prf
	}
	return json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":     placeholderClientData,
			"attestationObject":  EncodeID(c.AttestationObject),
			"transports":         []string{"internal", "hybrid"},
			"authenticatorData":  EncodeID(c.AuthenticatorData),
			"publicKeyAlgorithm": AlgES256,
			"publicKey":          EncodeID(c.PublicKeySPKI),
		},
		"clientExtensionResults": ext,
	})
}

// AssertionResponseJSON builds the AuthenticationResponseJSON Android expects.
// prf is nil if there is no PRF result.
func AssertionResponseJSON(credentialID, authData, signature, userHandle []byte, prf *PRFResult) ([]byte, error) {
	id := EncodeID(credentialID)
	ext := map[string]any{}
	if prf != nil {
		ext["prf"] = prf
	}
	return json.Marshal(map[string]any{
		"id": id, "rawId": id, "type": "public-key", "authenticatorAttachment": "platform",
		"response": map[string]any{
			"clientDataJSON":    placeholderClientData,
			"authenticatorData": EncodeID(authData),
			"signature":         EncodeID(signature),
			"userHandle":        EncodeID(userHandle),
		},
		"clientExtensionResults": ext,
	})
}
