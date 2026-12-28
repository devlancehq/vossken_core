package sync

import (
	"errors"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/protocol"
)

// Sync errors: typed codes with fixed, user-safe messages. Nothing the server
// sends is ever shown; its error code only picks one of these.
var (
	errNetwork         = vault.NewError(vault.CodeNetwork, "Can't reach the server. Check the address and your connection.", nil)
	errIdentityChanged = vault.NewError(vault.CodeServerIdentityChanged, "The server's identity doesn't match its pin", nil)
	errBadServer       = vault.NewError(vault.CodeInvalidArgument, "The server address or pin is not valid", nil)
	errServerAnswer    = vault.NewError(vault.CodeServerError, "The server sent an answer Vossken can't use", nil)
	errServer          = vault.NewError(vault.CodeServerError, "Something went wrong on the server. Try again later.", nil)
	errUnsupported     = vault.NewError(vault.CodeServerUnsupported, "This server needs another Vossken version", nil)
	errLoginNeeded     = vault.NewError(vault.CodeLoginNeeded, "Enter your master password to sync again", nil)
	errSignUp          = vault.NewError(vault.CodeSignUpNotAllowed, "This invite can't be used. Ask the server's owner for a new one.", nil)
	errQuota           = vault.NewError(vault.CodeQuotaExceeded, "The vault is full on the server", nil)
	errTooMany         = vault.NewError(vault.CodeTooManyRequests, "Too many attempts. Try again later.", nil)
	errHeaderConflict  = vault.NewError(vault.CodeConflict, "The vault was changed on another device. Sync, then try again.", nil)
	errAlreadyOn       = vault.NewError(vault.CodeInvalidArgument, "Sync is already on for this vault", nil)
	errVaultTaken      = vault.NewError(vault.CodeConflict, "A vault with this ID is already on the server", nil)
	errSignedOut       = vault.NewError(vault.CodeSignedOut, "This device was signed out of sync", nil)
	errOwnDevice       = vault.NewError(vault.CodeInvalidArgument, "To stop syncing on this device, turn sync off", nil)
	errNoDevice        = vault.NewError(vault.CodeNotFound, "This device is not on the server", nil)

	// errRollback: the server's header is older than ours, or differs at the same
	// rev. Sync stops; local data stays.
	errRollback = vault.NewError(vault.CodeTampered, "The server sent an older or different vault header. Sync stopped.", nil)
	// errUnsafeKDF: the server's KDF params are outside the limits.
	errUnsafeKDF = vault.NewError(vault.CodeTampered, "The server asked for unsafe password settings. Sync stopped.", nil)
)

// statusError is a server error answer: its code and Retry-After. It never
// leaves this package; flows map it with userError.
type statusError struct {
	code       protocol.Code
	retryAfter int
}

func (e *statusError) Error() string { return "sync: server answered " + string(e.code) }

// isCode reports whether err is a server answer with code c.
func isCode(err error, c protocol.Code) bool {
	var se *statusError
	return errors.As(err, &se) && se.code == c
}

// userError maps a server answer to the default error for a flow. Flows handle
// their special codes first.
func userError(err error) error {
	var se *statusError
	if !errors.As(err, &se) {
		return err
	}
	switch se.code {
	case protocol.CodeUnauthorized:
		return errLoginNeeded
	case protocol.CodeSignUpNotAllowed:
		return errSignUp
	case protocol.CodeQuotaExceeded:
		return errQuota
	case protocol.CodeTooManyRequests:
		return errTooMany
	case protocol.CodeDeviceRevoked:
		return errSignedOut
	case protocol.CodeInternal:
		return errServer
	default: // BAD_REQUEST, FORBIDDEN, NOT_FOUND, CONFLICT, GONE in a place they don't belong
		return errServerAnswer
	}
}
