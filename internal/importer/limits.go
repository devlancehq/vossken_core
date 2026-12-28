package importer

import (
	"strconv"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// Limits. Variables so tests can lower them.
var (
	maxFileBytes  int64 = 256 << 20 // the file, and a decrypted Bitwarden payload
	maxEntries          = 100_000   // entries + folders
	maxColumns          = 256       // CSV
	maxLineBytes        = 1 << 20   // CSV, one physical line
	maxJSONDepth        = 32
	maxListedRows       = 1_000 // rows listed in a result; counts stay exact

	// KDF upper limits for protected Bitwarden files, checked before deriving.
	// Argon2id uses the vault's own limits; PBKDF2 allows up to 2,000,000 iterations
	// (Bitwarden's maximum). There are no lower limits: a weak file key only weakens
	// the user's own file.
	maxPBKDF2Iterations = 2_000_000
)

var (
	ErrFileTooLarge    = newErr(CodeTooLarge, "The file is larger than 256 MiB")
	ErrTooManyEntries  = newErr(CodeTooLarge, "The file has more than 100,000 entries")
	ErrTooManyColumns  = newErr(CodeTooLarge, "The file has more than 256 columns")
	ErrJSONTooDeep     = newErr(CodeTooLarge, "The file is nested too deeply")
	errLineTooLongBase = "A line in the file is longer than 1 MiB"
)

func lineTooLong(line int) *vault.Error {
	return newErr(CodeTooLarge, errLineTooLongBase+" (line "+strconv.Itoa(line)+")")
}

func entryTooLarge(row int, csv bool) *vault.Error {
	return newErr(CodeTooLarge, rowWord(csv)+" "+strconv.Itoa(row)+" is larger than 256 KiB")
}

func entryRefused(row int, csv bool) *vault.Error {
	return newErr(CodeTooLarge, rowWord(csv)+" "+strconv.Itoa(row)+" has a value over Vossken's limits")
}

func rowWord(csv bool) string {
	if csv {
		return "Row"
	}
	return "Entry"
}
