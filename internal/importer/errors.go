// Package importer imports exports from other password managers into the vault
// as new records.
//
// Formats: chrome-csv (Chrome / Edge / Brave), firefox-csv, apple-csv (Apple
// Passwords), safari (its ZIP), bitwarden-json (plain and password-protected), and generic-csv (any
// CSV with a header row and a column mapping). Another app can also send its data
// straight through the system (received.go).
//
// Rules:
//   - Callers only get counts, CSV header names, row numbers and reason codes,
//     never values.
//   - Two steps: Preview, then Commit with the file's SHA-256 from the preview.
//     Commit reads the file again and refuses a changed one.
//   - One transaction, all or nothing, with new IDs.
//   - Everything goes into a new top-level folder "Imported from <app> · <date>";
//     source folders become subfolders. Existing records are never changed.
//   - Size limits are checked before and while decoding (limits.go).
//   - No network.
//   - File bytes and decrypted data are wiped after use (best effort: parsed
//     values are Go strings).
package importer

import "github.com/devlancehq/vossken_core/internal/vault"

// Import error codes. WRONG_PASSWORD is reused for the Bitwarden file password.
const (
	// CodeFormat: the file doesn't match the chosen app's format.
	CodeFormat vault.Code = "IMPORT_FORMAT"
	// CodeTooLarge: a size or count limit was exceeded.
	CodeTooLarge vault.Code = "IMPORT_TOO_LARGE"
	// CodeChanged: the file isn't the one that was previewed.
	CodeChanged vault.Code = "IMPORT_CHANGED"
	// CodeRestricted: an "account restricted" Bitwarden export, which only Bitwarden can open.
	CodeRestricted vault.Code = "IMPORT_RESTRICTED"
)

func newErr(code vault.Code, msg string) *vault.Error { return vault.NewError(code, msg, nil) }

var (
	ErrChanged = newErr(CodeChanged, "The file changed after it was checked. Start the import again.")
	// ErrWrongFilePassword is the only error for any failure to open a protected
	// Bitwarden file. It never says what failed.
	ErrWrongFilePassword = newErr(vault.CodeWrongPassword, "The file password is wrong")
	ErrRestricted        = newErr(CodeRestricted,
		"This Bitwarden export is locked to a Bitwarden account and can only be opened in Bitwarden. "+
			"Export it again with a file password.")
	ErrKDFLimits = newErr(CodeFormat, "This file asks for password settings Vossken doesn't accept")
	ErrNotUTF8   = newErr(CodeFormat, "This file isn't plain text (UTF-8)")
	ErrUnread    = newErr(vault.CodeIOError, "The file could not be read")
	// ErrNotRegular: pipes, sockets and directories. The file must be read twice
	// (preview and commit), which a pipe can't do.
	ErrNotRegular  = newErr(vault.CodeIOError, "The file could not be read. Save it on this device first.")
	ErrBadOptions  = newErr(vault.CodeInvalidArgument, "Invalid import options")
	ErrBadFormatID = newErr(vault.CodeInvalidArgument, "Unknown import format")
)

// formatErr: the file doesn't look like an export of the chosen app.
func formatErr(f Format) *vault.Error {
	if f == FormatGeneric {
		return newErr(CodeFormat, "This doesn't look like a CSV file with a header row")
	}
	if f == FormatReceived {
		return newErr(CodeFormat, "Vossken can't read what the other app sent")
	}
	return newErr(CodeFormat, "This doesn't look like "+article(f)+" "+appNames[f]+" export")
}

func article(f Format) string {
	if f == FormatApple {
		return "an"
	}
	return "a"
}
