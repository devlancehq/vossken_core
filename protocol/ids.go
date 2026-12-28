package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// IDSize is the size of vault, record and device IDs (128 bits). On the wire they
// are 32 lowercase hex characters, so they never contain '|'.
const IDSize = 16

// Nonces and tokens are 32 bytes, base64url without padding (43 characters). Tokens are
// random; a nonce is opaque to the client, and the server decides how it makes one.
const (
	NonceSize = 32
	TokenSize = 32
)

// encodedRandomLen is the length of base64url(32 bytes) without padding.
const encodedRandomLen = 43

// ErrInvalidID: not 32 lowercase hex characters. The ID is never put in the message.
var ErrInvalidID = errors.New("protocol: ID must be 32 lowercase hex characters")

// ValidateID checks a vault, record or device ID.
func ValidateID(id string) error {
	if len(id) != 2*IDSize {
		return ErrInvalidID
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return ErrInvalidID
		}
	}
	return nil
}

var b64url = base64.RawURLEncoding.Strict()

// NewNonce returns 32 random bytes in the nonce format.
func NewNonce() string { return newRandom() }

// NewToken returns a fresh opaque token (access, refresh or invite).
func NewToken() string { return newRandom() }

func newRandom() string {
	b := make([]byte, 32)
	// Never continue without randomness.
	if _, err := rand.Read(b); err != nil {
		panic("protocol: crypto/rand failed")
	}
	return b64url.EncodeToString(b)
}

// ValidNonce checks that s is base64url (no padding) of 32 bytes.
func ValidNonce(s string) bool { return validRandom(s) }

// ValidToken checks that s is base64url (no padding) of 32 bytes.
func ValidToken(s string) bool { return validRandom(s) }

func validRandom(s string) bool {
	if len(s) != encodedRandomLen {
		return false
	}
	b, err := b64url.DecodeString(s) // the length check above also rules out skipped line breaks
	return err == nil && len(b) == 32
}
