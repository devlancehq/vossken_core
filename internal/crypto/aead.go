package crypto

import (
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Blob format v1: [version 0x01][nonce 24 B][ciphertext][tag 16 B].
// The version byte is part of the AEAD associated data, so changing it fails the open.
const (
	BlobVersion1 byte = 0x01
	NonceSize         = chacha20poly1305.NonceSizeX
	TagSize           = chacha20poly1305.Overhead
	BlobOverhead      = 1 + NonceSize + TagSize
)

// Seal encrypts plaintext with XChaCha20-Poly1305 under a fresh random nonce
// and binds it to aad. 24-byte random nonces are safe for any realistic number
// of messages per key.
func Seal(key, plaintext []byte, aad string) ([]byte, error) {
	return sealWithNonce(key, RandomBytes(NonceSize), plaintext, aad)
}

// sealWithNonce exists only so tests can produce pinned vectors. Production code uses Seal.
func sealWithNonce(key, nonce, plaintext []byte, aad string) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("%w: nonce must be %d bytes", ErrInvalidArgument, NonceSize)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: bad key", ErrInvalidArgument)
	}
	blob := make([]byte, 0, BlobOverhead+len(plaintext))
	blob = append(blob, BlobVersion1)
	blob = append(blob, nonce...)
	return aead.Seal(blob, nonce, plaintext, associatedData(BlobVersion1, aad)), nil
}

// Open decrypts a blob made by Seal with the same key and aad. Every failure
// returns ErrAuthFailed without detail, except an unknown version byte
// (ErrUnknownBlobVersion). The caller should Wipe the plaintext when done.
func Open(key, blob []byte, aad string) ([]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: key must be %d bytes", ErrInvalidArgument, KeySize)
	}
	if len(blob) < BlobOverhead {
		return nil, ErrAuthFailed
	}
	if blob[0] != BlobVersion1 {
		return nil, ErrUnknownBlobVersion
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("%w: bad key", ErrInvalidArgument)
	}
	nonce := blob[1 : 1+NonceSize]
	ct := blob[1+NonceSize:]
	pt, err := aead.Open(nil, nonce, ct, associatedData(blob[0], aad))
	if err != nil {
		return nil, ErrAuthFailed
	}
	return pt, nil
}

func associatedData(version byte, aad string) []byte {
	ad := make([]byte, 0, 1+len(aad))
	ad = append(ad, version)
	return append(ad, aad...)
}
