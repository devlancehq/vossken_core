package backup

import (
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// now is the export clock; tests replace it.
var now = time.Now

// ExportResult reports what an export wrote.
type ExportResult struct {
	Records int      // rows written (tombstones included)
	Damaged []string // rows that don't open; not exported
}

// Export writes an encrypted backup of the unlocked store to path. It never
// replaces an existing file (see writeNew).
func Export(s *store.Store, path string) (ExportResult, error) {
	if path == "" {
		return ExportResult{}, store.ErrBadPath
	}
	if _, err := os.Lstat(path); err == nil {
		return ExportResult{}, ErrExists
	}
	good, damaged, err := s.Sealed()
	if err != nil {
		return ExportResult{}, err
	}
	if len(good) > maxRecords {
		return ExportResult{}, ErrTooLarge
	}
	header := encodeHeader(s.Vault().Header())
	sum := sha256.Sum256(header)
	exportedAt := now().UTC().Format(time.RFC3339Nano)
	pt := encodeBody(good)
	body, err := s.Vault().SealBackupBody(exportedAt, sum[:], pt)
	crypto.Wipe(pt)
	if err != nil {
		return ExportResult{}, err
	}
	file := encodeFile(exportedAt, header, body)
	if int64(len(file)) > maxFileBytes {
		return ExportResult{}, ErrTooLarge
	}
	if err := writeNew(path, file); err != nil {
		return ExportResult{}, err
	}
	return ExportResult{Records: len(good), Damaged: damaged}, nil
}

func ioErr(cause error) error {
	return vault.NewError(vault.CodeIOError, "The backup file could not be read or written", cause)
}

// opened is a backup that passed its checks, with its own unlocked vault (wipe with v.Lock()).
type opened struct {
	v       *vault.Vault
	sealed  []vault.SealedRecord // rows that open, as in the file
	records []*vault.Record      // the same rows, opened
	skipped []string             // rows that don't open; never applied
}

// load runs every check in order and writes nothing: size, outer format, KDF
// limits, account key (WRONG_PASSWORD), body (TAMPERED), record list, each row.
func load(backupPath string, password, secretKey []byte, prog *Progress) (*opened, error) {
	raw, err := readBackupFile(backupPath)
	if err != nil {
		return nil, err
	}
	pf, err := parseFile(raw)
	if err != nil {
		return nil, err
	}
	prog.set(PhaseOpening, 0, 0)
	v, err := vault.Open(pf.header)
	if err != nil {
		return nil, err
	}
	if err := v.Unlock(password, secretKey); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			v.Lock()
		}
	}()
	pt, err := v.OpenBackupBody(pf.exportedAt, pf.headerHash, pf.body)
	if err != nil {
		return nil, err
	}
	rows, err := parseBody(pt)
	crypto.Wipe(pt)
	if err != nil {
		return nil, err
	}
	o := &opened{v: v}
	prog.set(PhaseChecking, 0, len(rows))
	for i, sr := range rows {
		prog.set(PhaseChecking, i, len(rows))
		rec, err := v.OpenRecord(sr)
		switch {
		case err == nil && rec.Kind == vault.RecordDevice:
			// Backups never contain device records; drop any another writer put in.
		case err == nil:
			o.sealed, o.records = append(o.sealed, sr), append(o.records, rec)
		case vault.CodeOf(err) == vault.CodeTampered:
			o.skipped = append(o.skipped, sr.Meta.ID)
		default:
			return nil, err
		}
	}
	prog.set(PhaseChecking, len(rows), len(rows))
	ok = true
	return o, nil
}

// readBackupFile reads a backup file with the size limit, read-only.
func readBackupFile(backupPath string) ([]byte, error) {
	f, err := os.Open(backupPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, vault.NewError(vault.CodeNotFound, "There is no backup file at this path", nil)
		}
		return nil, ioErr(err)
	}
	defer func() { _ = f.Close() }() // read-only
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, ErrNotBackup
	} else if fi.Size() > maxFileBytes {
		return nil, ErrTooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, ioErr(err)
	}
	return raw, nil
}

// Info is what a backup says about itself without any key: format, exportedAt
// and the header's vault ID. The records stay sealed.
type Info struct {
	ExportedAt  string // RFC 3339, as written by Export
	SameVaultID bool   // the header names vaultID; only Import can prove it is the same vault
	Bytes       int64
}

// ReadInfo checks the outer layer of a backup and compares its vault ID with
// vaultID. Nothing is derived or decrypted.
func ReadInfo(backupPath, vaultID string) (Info, error) {
	raw, err := readBackupFile(backupPath)
	if err != nil {
		return Info{}, err
	}
	pf, err := parseFile(raw)
	if err != nil {
		return Info{}, err
	}
	return Info{ExportedAt: pf.exportedAt, SameVaultID: vaultID != "" && pf.header.VaultID == vaultID,
		Bytes: int64(len(raw))}, nil
}

// Result reports what a restore or import did.
type Result struct {
	Added      int      // new live records
	Updated    int      // live records replaced by the backup's version
	Deleted    int      // live records turned into tombstones
	Conflicts  int      // conflict copies created
	Skipped    int      // rows not applied
	SkippedIDs []string // their IDs

	// Why rows were skipped (they add up to Skipped).
	SkippedUnreadable  int // the backup's row doesn't open
	SkippedDamagedHere int // this vault's row doesn't open; left untouched
	SkippedUnsupported int // a newer app's record in a conflict; this vault's is kept

	// Same-vault Merge only: backup records not applied because this vault already
	// has them (Unchanged), has a newer edit (KeptNewer), or deleted them after the
	// backup was made (DeletedHere*).
	Unchanged          int
	KeptNewer          int
	DeletedHereItems   int
	DeletedHereFolders int

	// Restorable holds the DeletedHere records for RestoreDeleted (nil if none).
	Restorable *Restorable
}

// Restore creates a new vault file at vaultPath from a backup, for a device with
// no vault. The backup's password and Secret Key keep working; the device gets a
// new device ID and sync is off. Bad rows are skipped and reported. On any error
// no file is left behind.
func Restore(vaultPath, backupPath string, password, secretKey []byte) (*store.Store, Result, error) {
	o, err := load(backupPath, password, secretKey, nil)
	if err != nil {
		return nil, Result{}, err
	}
	s, err := store.CreateFromBackup(vaultPath, o.v, o.sealed)
	if err != nil {
		o.v.Lock()
		return nil, Result{}, err
	}
	res := Result{Skipped: len(o.skipped), SkippedIDs: o.skipped}
	for _, r := range o.records {
		if r.Kind != vault.RecordTombstone {
			res.Added++
		}
	}
	return s, res, nil
}
