package vault

import (
	"errors"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/protocol"
)

// Code is an API error code, sent in the JSON error envelope.
type Code string

const (
	CodeInvalidHandle   Code = "INVALID_HANDLE"
	CodeInvalidArgument Code = "INVALID_ARGUMENT"
	CodeLocked          Code = "LOCKED"
	CodeWrongPassword   Code = "WRONG_PASSWORD"
	CodeTampered        Code = "TAMPERED"
	CodeNotFound        Code = "NOT_FOUND"
	CodeIOError         Code = "IO_ERROR"
	CodeInternal        Code = "INTERNAL"
	CodeConflict        Code = "CONFLICT" // the record changed since it was read

	// Sync
	CodeServerIdentityChanged Code = "SERVER_IDENTITY_CHANGED" // the server's key doesn't match the pin
	CodeNetwork               Code = "NETWORK"                 // server not reachable, timeout, TLS failure
	CodeServerUnsupported     Code = "SERVER_UNSUPPORTED"      // the server speaks another API version
	CodeServerError           Code = "SERVER_ERROR"            // 5xx or an answer that breaks the protocol
	CodeSignUpNotAllowed      Code = "SIGN_UP_NOT_ALLOWED"     // invite wrong, used or expired, or sign-up closed
	CodeQuotaExceeded         Code = "QUOTA_EXCEEDED"          // the vault is full on the server
	CodeTooManyRequests       Code = "TOO_MANY_REQUESTS"       // rate limited: try later
	CodeLoginNeeded           Code = "LOGIN_NEEDED"            // password changed on another device
	CodeSyncOff               Code = "SYNC_OFF"                // the call needs sync to be on
	CodeSignedOut             Code = "SIGNED_OUT"              // another device signed this one out of sync
)

// Error is an error with an API code and a fixed, user-safe message. Messages
// never contain keys, plaintext, passwords or vault data.
type Error struct {
	Code Code
	Msg  string
	err  error // for errors.Is only; never shown
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.err }

// Is matches by code and message, so a wrapped copy still matches its sentinel.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code && t.Msg == e.Msg
}

var (
	ErrLocked = &Error{Code: CodeLocked, Msg: "The vault is locked"}

	// ErrWrongPassword is the only error for a failed account-key open. It never
	// says whether the password or the Secret Key was wrong.
	ErrWrongPassword = &Error{Code: CodeWrongPassword, Msg: "The password or Secret Key is wrong"}

	ErrTampered        = &Error{Code: CodeTampered, Msg: "The vault data was changed outside Vossken or is damaged"}
	ErrAlreadyUnlocked = &Error{Code: CodeInvalidArgument, Msg: "The vault is already unlocked"}
	ErrHeaderMismatch  = &Error{Code: CodeInternal, Msg: "The header belongs to another vault"}

	// ErrRecordChanged: the record changed since the edit was based on it. Nothing was written.
	ErrRecordChanged = &Error{Code: CodeConflict, Msg: "This entry was changed elsewhere. Reload and try again."}

	// ErrConcurrentChange: the header changed during a slow call, so its result was
	// discarded. The app can retry.
	ErrConcurrentChange = &Error{Code: CodeInternal, Msg: "The vault changed during the operation, please try again"}
)

// NewError builds an API error. msg is shown to users, so it must be a fixed
// text; cause is only for errors.Is.
func NewError(code Code, msg string, cause error) *Error {
	return &Error{Code: code, Msg: msg, err: cause}
}

func tampered(err error) error {
	return &Error{Code: ErrTampered.Code, Msg: ErrTampered.Msg, err: err}
}

// CodeOf returns the API code of an error. Unknown errors are INTERNAL.
func CodeOf(err error) Code {
	if err == nil {
		return ""
	}
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	switch {
	case errors.Is(err, crypto.ErrInvalidArgument), errors.Is(err, crypto.ErrNeedsNewerVersion),
		errors.Is(err, protocol.ErrInvalidID), errors.Is(err, protocol.ErrBadField):
		return CodeInvalidArgument
	case errors.Is(err, crypto.ErrAuthFailed), errors.Is(err, crypto.ErrUnknownBlobVersion),
		errors.Is(err, ErrInvalidVersionVector):
		// Outside unlock, any failure to open stored data is tampering.
		return CodeTampered
	}
	return CodeInternal
}
