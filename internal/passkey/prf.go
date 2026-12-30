package passkey

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
)

// The WebAuthn PRF extension: a site sends a value and gets back a key that only
// this passkey can make, for example to encrypt data. The same value always gives
// the same key. Vossken always verifies the user, so one secret per passkey is enough.

// PRFSecretSize is the size of the secret stored with a passkey.
const PRFSecretSize = 32

// PRFInput holds the site's values as they were sent, not hashed. Second is nil
// if the site sent only one.
type PRFInput struct {
	First, Second []byte
}

// PRFRequest is the "prf" part of a request.
type PRFRequest struct {
	Eval         *PRFInput
	ByCredential map[string]*PRFInput // sign-in only; the key is the credential ID (EncodeID)
}

// PRFResult is the "prf" part of clientExtensionResults.
type PRFResult struct {
	Enabled *bool      `json:"enabled,omitempty"` // only when creating
	Results *PRFOutput `json:"results,omitempty"`
}

// PRFOutput holds the resulting keys as base64url. Known limit: strings can't be wiped.
type PRFOutput struct {
	First  string `json:"first"`
	Second string `json:"second,omitempty"`
}

// NewPRFSecret makes the secret for a new passkey. The caller wipes it.
func NewPRFSecret() []byte {
	b := make([]byte, PRFSecretSize)
	if _, err := rand.Read(b); err != nil {
		panic("passkey: no randomness") // never continue without randomness
	}
	return b
}

// ParsePRF reads the "prf" part of a request. nil means the site didn't ask for it.
func ParsePRF(b []byte, create bool) (*PRFRequest, error) {
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	type values struct {
		First  *string `json:"first"`
		Second *string `json:"second"`
	}
	var o struct {
		Eval             *values            `json:"eval"`
		EvalByCredential map[string]*values `json:"evalByCredential"`
	}
	if err := decodeOptions(b, &o); err != nil {
		return nil, err
	}
	// A new passkey has no ID yet that the site could name.
	if create && o.EvalByCredential != nil {
		return nil, ErrBadInput
	}
	input := func(v *values) (*PRFInput, error) {
		if v == nil || v.First == nil {
			return nil, ErrBadInput
		}
		in := &PRFInput{}
		var err error
		if in.First, err = b64url(*v.First); err != nil {
			return nil, ErrBadInput
		}
		if v.Second != nil {
			if in.Second, err = b64url(*v.Second); err != nil {
				return nil, ErrBadInput
			}
		}
		return in, nil
	}
	r := &PRFRequest{ByCredential: make(map[string]*PRFInput, len(o.EvalByCredential))}
	var err error
	if o.Eval != nil {
		if r.Eval, err = input(o.Eval); err != nil {
			return nil, err
		}
	}
	for k, v := range o.EvalByCredential {
		id, err := b64url(k)
		if err != nil || len(id) == 0 {
			return nil, ErrBadInput
		}
		if r.ByCredential[EncodeID(id)], err = input(v); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// For returns the values for one passkey: its own, else the general ones, else nil.
func (r *PRFRequest) For(credentialID string) *PRFInput {
	if r == nil {
		return nil
	}
	if in := r.ByCredential[credentialID]; in != nil {
		return in
	}
	return r.Eval
}

// EvalPRF calculates the keys for the site's values.
func EvalPRF(secret []byte, in *PRFInput) (*PRFOutput, error) {
	if len(secret) != PRFSecretSize || in == nil {
		return nil, ErrBadInput
	}
	out := &PRFOutput{First: evalOne(secret, in.First)}
	if in.Second != nil {
		out.Second = evalOne(secret, in.Second)
	}
	return out, nil
}

// evalOne is HMAC-SHA-256(secret, SHA-256("WebAuthn PRF" ‖ 0x00 ‖ value)). The
// prefix keeps a website from reaching results meant for other uses of the secret.
func evalOne(secret, value []byte) string {
	salt := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), value...))
	m := hmac.New(sha256.New, secret)
	m.Write(salt[:])
	return EncodeID(m.Sum(nil))
}
