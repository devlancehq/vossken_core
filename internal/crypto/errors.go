package crypto

import "errors"

// Errors never contain key material, plaintext or user input.
var (
	// ErrInvalidArgument: bad input such as a wrong key size, KDF params out of range,
	// a malformed ID or a Secret Key typo.
	ErrInvalidArgument = errors.New("invalid argument")

	// ErrAuthFailed: an AEAD open failed. It deliberately doesn't say why.
	ErrAuthFailed = errors.New("authentication failed")

	// ErrNeedsNewerVersion: a Secret Key with an unknown version prefix ("V2-", ...).
	ErrNeedsNewerVersion = errors.New("needs a newer Vossken version")

	// ErrUnknownBlobVersion: the version byte isn't 0x01. It is kept apart from
	// ErrAuthFailed so it always maps to TAMPERED, never to WRONG_PASSWORD.
	ErrUnknownBlobVersion = errors.New("unknown blob version")
)
