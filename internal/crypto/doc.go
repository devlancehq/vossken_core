// Package crypto holds every cryptographic building block Vossken uses.
//
// It wraps the standard library and golang.org/x/crypto (no custom primitives) to
// pin algorithms and sizes, validate every input, and keep secrets out of errors.
//
// Secrets are []byte so callers can Wipe them (best effort: Go may have copied
// them, and strings can't be wiped).
//
// A failed open is ErrAuthFailed, or ErrUnknownBlobVersion for an unknown version
// byte. The vault layer decides what ErrAuthFailed means: WRONG_PASSWORD when
// opening the account key at unlock, restore or import, and TAMPERED everywhere
// else. ErrUnknownBlobVersion is always TAMPERED.
package crypto
