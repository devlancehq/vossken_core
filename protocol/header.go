package protocol

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
)

// Header is the vault header as the server stores it: everything a device needs
// to unlock, nothing that allows offline guessing without the Secret Key. It has
// the same keys and encoding as a backup's header.
//
// HeaderRev rises by one with every password change. The server only accepts
// rev = current + 1, and a device never adopts a lower or equal rev, so an old
// header (with an old password) can't come back. On the wire the header travels
// as a JSON string of its canonical bytes, so signatures cover exact bytes.
type Header struct {
	HeaderRev         uint64 `json:"headerRev"`
	KDF               KDF    `json:"kdf"`
	Salt              string `json:"salt"`
	VaultID           string `json:"vaultId"`
	WrappedAccountKey string `json:"wrappedAccountKey"`
}

// WrappedAccountKeySize: version byte + nonce + 32-byte key + tag.
const WrappedAccountKeySize = 1 + 24 + 32 + 16

// MaxHeaderLen is far above any valid header (about 250 bytes).
const MaxHeaderLen = 1024

// MaxHeaderRev keeps the revision inside SQLite's signed 64-bit integers.
const MaxHeaderRev = math.MaxInt64

// ErrBadHeader: the header is malformed, not canonical or outside the limits.
var ErrBadHeader = errors.New("protocol: invalid vault header")

var b64std = base64.StdEncoding.Strict()

// EncodeHeader returns the canonical header bytes as a string.
func EncodeHeader(h Header) string { return string(Marshal(h)) }

// ParseHeader parses canonical header bytes and checks every field against its limits.
func ParseHeader(s string) (Header, error) {
	if len(s) == 0 || len(s) > MaxHeaderLen {
		return Header{}, ErrBadHeader
	}
	var h Header
	if err := DecodeStrict([]byte(s), &h); err != nil {
		return Header{}, ErrBadHeader
	}
	if err := h.Validate(); err != nil {
		return Header{}, err
	}
	return h, nil
}

// Validate checks the fields of h (ParseHeader does this too).
func (h Header) Validate() error {
	if h.HeaderRev < 1 || h.HeaderRev > MaxHeaderRev || ValidateID(h.VaultID) != nil || h.KDF.Validate() != nil {
		return ErrBadHeader
	}
	salt, err := DecodeBase64(h.Salt)
	if err != nil || !validSaltLen(len(salt)) {
		return ErrBadHeader
	}
	wk, err := DecodeBase64(h.WrappedAccountKey)
	if err != nil || len(wk) != WrappedAccountKeySize {
		return ErrBadHeader
	}
	return nil
}

// SaltBytes returns the decoded salt. Call Validate first.
func (h Header) SaltBytes() ([]byte, error) { return DecodeBase64(h.Salt) }

// WrappedAccountKeyBytes returns the decoded wrapped account key. Call Validate first.
func (h Header) WrappedAccountKeyBytes() ([]byte, error) {
	return DecodeBase64(h.WrappedAccountKey)
}

// HeaderHash is the hex SHA-256 of the exact header bytes.
func HeaderHash(header string) string {
	sum := sha256.Sum256([]byte(header))
	return hex.EncodeToString(sum[:])
}

// EncodeBase64 / DecodeBase64 are the strict standard base64 used for every binary field.
func EncodeBase64(b []byte) string { return b64std.EncodeToString(b) }

// ErrBadBase64: not the canonical standard base64 of some bytes.
var ErrBadBase64 = errors.New("protocol: invalid base64")

// DecodeBase64 accepts only the exact encoding of its result: canonical padding,
// and no line breaks (which encoding/base64 would otherwise skip).
func DecodeBase64(s string) ([]byte, error) {
	b, err := b64std.DecodeString(s)
	if err != nil || b64std.EncodedLen(len(b)) != len(s) {
		return nil, ErrBadBase64
	}
	return b, nil
}
