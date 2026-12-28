package store

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"

	"github.com/mattn/go-sqlite3"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// driverName is our own go-sqlite3 registration, so the ConnectHook runs for our connections only.
const driverName = "vossken_sqlite3"

func init() {
	sql.Register(driverName, &sqlite3.SQLiteDriver{
		ConnectHook: func(c *sqlite3.SQLiteConn) error {
			// Apple: plain fsync doesn't flush the drive cache; F_FULLFSYNC makes commits
			// survive power loss.
			for _, p := range []string{"PRAGMA fullfsync = ON", "PRAGMA checkpoint_fullfsync = ON"} {
				if _, err := c.Exec(p, nil); err != nil {
					return err
				}
			}
			return nil
		},
	})
}

var (
	ErrBadPath   = vault.NewError(vault.CodeInvalidArgument, "Invalid vault file path", nil)
	ErrExists    = vault.NewError(vault.CodeInvalidArgument, "A file already exists at this path", nil)
	ErrNoVault   = vault.NewError(vault.CodeNotFound, "There is no vault file at this path", nil)
	ErrNotVault  = vault.NewError(vault.CodeInvalidArgument, "This file is not a Vossken vault", nil)
	ErrNewer     = vault.NewError(vault.CodeInvalidArgument, "This vault needs a newer Vossken version", nil)
	ErrSettings  = vault.NewError(vault.CodeInternal, "The vault database settings could not be verified", nil)
	errIOMessage = "The vault file could not be read or written"
)

func ioErr(cause error) error { return vault.NewError(vault.CodeIOError, errIOMessage, cause) }

// checkPath refuses an empty path and '?' or '#', which would end the file name
// in the SQLite URI.
func checkPath(path string) error {
	if path == "" || strings.ContainsAny(path, "?#\x00") {
		return ErrBadPath
	}
	return nil
}

// dsn builds the SQLite URI. mode=rw never creates the file: Create makes it
// first with mode 0600, and Open must fail on a missing file.
func dsn(path string) string {
	return "file:" + strings.ReplaceAll(path, "%", "%25") +
		"?mode=rw&_journal_mode=WAL&_synchronous=FULL&_secure_delete=on&_foreign_keys=on" +
		"&_txlock=immediate&_busy_timeout=5000"
}

// openDB opens one connection and checks every setting. A file that isn't an
// SQLite database gives ErrNotVault.
func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open(driverName, dsn(path))
	if err != nil {
		return nil, ioErr(err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := verifySettings(db); err != nil {
		_ = db.Close() // already failing
		return nil, err
	}
	return db, nil
}

// verifySettings refuses a connection whose durability or safety settings aren't
// exactly what we asked for.
func verifySettings(db *sql.DB) error {
	checks := []struct{ pragma, want string }{
		{"journal_mode", "wal"},
		{"synchronous", "2"}, // FULL
		{"secure_delete", "1"},
		{"foreign_keys", "1"},
		{"fullfsync", "1"},
		{"checkpoint_fullfsync", "1"},
	}
	for _, c := range checks {
		var got string
		if err := db.QueryRow("PRAGMA " + c.pragma).Scan(&got); err != nil {
			if isNotADB(err) {
				return ErrNotVault
			}
			return ioErr(err)
		}
		if got != c.want {
			return vault.NewError(vault.CodeInternal, ErrSettings.Msg, errors.New(c.pragma+" = "+got))
		}
	}
	rows, err := db.Query("PRAGMA compile_options")
	if err != nil {
		return ioErr(err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var opt string
		if err := rows.Scan(&opt); err != nil {
			return ioErr(err)
		}
		found = found || opt == "OMIT_LOAD_EXTENSION"
	}
	if err := rows.Err(); err != nil {
		return ioErr(err)
	}
	if !found {
		return vault.NewError(vault.CodeInternal, ErrSettings.Msg, errors.New("OMIT_LOAD_EXTENSION missing"))
	}
	return nil
}

func isNotADB(err error) bool {
	var se sqlite3.Error
	return errors.As(err, &se) && (se.Code == sqlite3.ErrNotADB || se.Code == sqlite3.ErrCorrupt)
}

// precheck reads the first 100 bytes before SQLite opens the file, because SQLite
// could change a foreign file before we refuse it. Foreign, empty and short files
// give ErrNotVault and stay unchanged.
//
// A user_version of 0 is accepted only with a non-empty -wal next to it (a crash
// right after Create). Known limit: a foreign WAL-mode database with a pending
// -wal reaches SQLite before it is refused.
func precheck(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return ioErr(err)
	}
	defer func() { _ = f.Close() }() // read-only
	var hdr [100]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return ErrNotVault // empty or shorter than an SQLite header
	}
	if string(hdr[:16]) != "SQLite format 3\x00" {
		return ErrNotVault
	}
	if binary.BigEndian.Uint32(hdr[60:64]) != 0 {
		return nil
	}
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() > 0 {
		return nil
	}
	return ErrNotVault
}

// checkpoint copies the WAL into the main file and truncates it.
func checkpoint(db *sql.DB) error {
	var busy, logFrames, done int
	if err := db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &done); err != nil {
		return ioErr(err)
	}
	if busy != 0 {
		return ioErr(errors.New("checkpoint busy"))
	}
	return nil
}
