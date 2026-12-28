package crypto

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
)

// IDSize is the size of vault, record and device IDs in bytes (128 bits).
const IDSize = 16

// RandomBytes returns n bytes from crypto/rand. It panics if the random source
// fails: carrying on with bad randomness would be far worse than crashing.
func RandomBytes(n int) []byte {
	if n < 0 {
		panic("crypto: negative RandomBytes length")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto: system random source failed")
	}
	return b
}

// NewID returns a random 128-bit ID as 32 lowercase hex characters.
func NewID() string {
	return hex.EncodeToString(RandomBytes(IDSize))
}

// ValidateID checks that id is 32 lowercase hex characters. IDs sit inside AAD
// strings, so this also keeps one AAD from being mistaken for another.
func ValidateID(id string) error {
	if len(id) != 2*IDSize {
		return fmt.Errorf("%w: ID must be 32 lowercase hex characters", ErrInvalidArgument)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("%w: ID must be 32 lowercase hex characters", ErrInvalidArgument)
		}
	}
	return nil
}
