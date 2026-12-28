package vault

import (
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Master password rules:
//   - Every use runs the password through Unicode NFC first, so the same password
//     typed on any keyboard or OS opens the vault.
//   - Only when a password is set (Create, ChangePassword) is it checked: valid
//     UTF-8, at least 10 characters, at most 1,024 bytes (after NFC).
//   - Unlock, restore and import never reject a password by its shape; they just try it.
const (
	MinPasswordRunes = 10
	MaxPasswordBytes = 1024
)

var (
	ErrPasswordNotUTF8  = &Error{Code: CodeInvalidArgument, Msg: "The password contains invalid characters"}
	ErrPasswordTooShort = &Error{Code: CodeInvalidArgument, Msg: "The password must have at least 10 characters"}
	ErrPasswordTooLong  = &Error{Code: CodeInvalidArgument, Msg: "The password must not be longer than 1,024 bytes"}
)

// normalizePassword returns a new slice with the NFC form of pw. The caller
// wipes it. Invalid UTF-8 is passed through. Known limit: the norm package may
// keep internal buffers we can't wipe.
func normalizePassword(pw []byte) []byte {
	return norm.NFC.Append(make([]byte, 0, len(pw)), pw...)
}

// normalizeNewPassword normalizes and checks a password that is being set.
func normalizeNewPassword(pw []byte) ([]byte, error) {
	if !utf8.Valid(pw) {
		return nil, ErrPasswordNotUTF8
	}
	n := normalizePassword(pw)
	switch {
	case len(n) > MaxPasswordBytes:
		crypto.Wipe(n)
		return nil, ErrPasswordTooLong
	case utf8.RuneCount(n) < MinPasswordRunes:
		crypto.Wipe(n)
		return nil, ErrPasswordTooShort
	}
	return n, nil
}
