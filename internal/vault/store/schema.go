package store

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// schemaV1 is file format 1, created in one transaction with the header, the
// sync_state row and user_version = 1.
//
// sync_state flags: login_needed (the server refused the login), signed_out
// (another device signed this one out), devices_seeded (the device list was
// seen once since sync was turned on). known_devices holds the device IDs this
// device has seen; acked = 0 means not yet acknowledged. IDs only, nothing secret.
// manifest holds the newest version of each manifest shard the server accepted,
// sealed like a record (see manifest.go).
const schemaV1 = `
CREATE TABLE header (id INTEGER PRIMARY KEY CHECK (id = 1), vault_id TEXT NOT NULL, kdf TEXT NOT NULL,
  salt BLOB NOT NULL, wrapped_account_key BLOB NOT NULL, header_rev INTEGER NOT NULL) STRICT;
CREATE TABLE records (id TEXT PRIMARY KEY, wrapped_key BLOB NOT NULL, blob BLOB NOT NULL, vv TEXT NOT NULL,
  deleted INTEGER NOT NULL CHECK (deleted IN (0,1)), modified_at TEXT NOT NULL, modified_by TEXT NOT NULL,
  dirty INTEGER NOT NULL DEFAULT 0 CHECK (dirty IN (0,1))) STRICT;
CREATE INDEX records_dirty ON records(dirty) WHERE dirty = 1;
CREATE TABLE sync_state (id INTEGER PRIMARY KEY CHECK (id = 1), device_id TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('offline','online')), server_url TEXT, pins TEXT,
  last_seq INTEGER NOT NULL DEFAULT 0,
  login_needed INTEGER NOT NULL DEFAULT 0 CHECK (login_needed IN (0,1)),
  signed_out INTEGER NOT NULL DEFAULT 0 CHECK (signed_out IN (0,1)),
  devices_seeded INTEGER NOT NULL DEFAULT 0 CHECK (devices_seeded IN (0,1))) STRICT;
CREATE TABLE known_devices (device_id TEXT PRIMARY KEY, acked INTEGER NOT NULL CHECK (acked IN (0,1))) STRICT;
CREATE TABLE quarantine (id TEXT NOT NULL, received_at TEXT NOT NULL, reason TEXT NOT NULL, raw BLOB NOT NULL) STRICT;
CREATE TABLE manifest (id TEXT PRIMARY KEY, wrapped_key BLOB NOT NULL, blob BLOB NOT NULL, vv TEXT NOT NULL,
  modified_at TEXT NOT NULL, modified_by TEXT NOT NULL) STRICT;
`

// File migrations. migrations[i] upgrades format i+1 to i+2. They need no keys
// and run at Open, before unlock. Each step and its user_version bump run in one
// transaction. Never change a released step; only append. A new file gets
// schemaV1 plus every step. Empty until the format first changes.
var migrations = []func(tx *sql.Tx) error{}

func latestFormat() int { return 1 + len(migrations) }

// LatestFormat is the vault file format this build writes.
func LatestFormat() int { return latestFormat() }

// migrate upgrades the file from format `from` to the latest. First it copies
// the file to "<path>.pre-v<from>" (0600); the copy is kept on failure and
// removed after the next unlock that opens every record. Returns the copy's path.
func migrate(db *sql.DB, path string, from int) (string, error) {
	pre := fmt.Sprintf("%s.pre-v%d", path, from)
	f, err := os.OpenFile(pre, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	switch {
	case err == nil:
		_ = f.Close() // empty file, nothing written
		// VACUUM INTO accepts an existing empty file and keeps its mode.
		if _, err := db.Exec("VACUUM INTO ?", pre); err != nil {
			_ = os.Remove(pre) // best effort; the original file is untouched
			return "", ioErr(err)
		}
	case errors.Is(err, os.ErrExist):
		// A copy from an earlier failed attempt holds the older state; keep it.
	default:
		return "", ioErr(err)
	}

	for v := from; v < latestFormat(); v++ {
		tx, err := db.Begin() // BEGIN IMMEDIATE
		if err != nil {
			return pre, ioErr(err)
		}
		if err := migrations[v-1](tx); err != nil {
			_ = tx.Rollback() // already failing
			return pre, vault.NewError(vault.CodeInternal, "Updating the vault file failed", err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", v+1)); err != nil {
			_ = tx.Rollback() // already failing
			return pre, ioErr(err)
		}
		if err := tx.Commit(); err != nil {
			return pre, ioErr(err)
		}
	}
	if err := checkIntegrity(db); err != nil {
		return pre, err
	}
	// Write the new user_version into the main file now (see precheck).
	return pre, checkpoint(db)
}

// checkIntegrity runs integrity_check and foreign_key_check.
func checkIntegrity(db *sql.DB) error {
	var res string
	if err := db.QueryRow("PRAGMA integrity_check").Scan(&res); err != nil {
		return ioErr(err)
	}
	if res != "ok" {
		return vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("integrity_check: "+res))
	}
	rows, err := db.Query("PRAGMA foreign_key_check")
	if err != nil {
		return ioErr(err)
	}
	defer rows.Close()
	if rows.Next() {
		return vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("foreign_key_check failed"))
	}
	return rows.Err()
}

// header.kdf is canonical JSON, parsed strictly:
//
//	{"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}
//
// Fields are in sorted key order so encoding/json writes canonical bytes.

type kdfJSON struct {
	Alg       string `json:"alg"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Time      uint32 `json:"time"`
}

func encodeKDF(p crypto.KDFParams) string {
	b, _ := json.Marshal(kdfJSON{Alg: p.Alg, MemoryKiB: p.MemoryKiB, Threads: p.Threads, Time: p.Time})
	return string(b)
}

// decodeKDF accepts only the exact canonical encoding. Limits are checked later,
// right before Argon2id.
func decodeKDF(s string, salt []byte) (crypto.KDFParams, error) {
	var j kdfJSON
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil || dec.More() {
		return crypto.KDFParams{}, errors.New("kdf: not valid JSON")
	}
	p := crypto.KDFParams{Alg: j.Alg, MemoryKiB: j.MemoryKiB, Threads: j.Threads, Time: j.Time, Salt: bytes.Clone(salt)}
	if encodeKDF(p) != s {
		return crypto.KDFParams{}, errors.New("kdf: not canonical")
	}
	return p, nil
}

// readHeader loads the header row. Anything malformed is TAMPERED.
func readHeader(q interface {
	QueryRow(string, ...any) *sql.Row
}) (vault.Header, error) {
	var (
		h       vault.Header
		kdf     string
		salt    []byte
		wrapped []byte
		rev     int64
	)
	err := q.QueryRow("SELECT vault_id, kdf, salt, wrapped_account_key, header_rev FROM header WHERE id = 1").
		Scan(&h.VaultID, &kdf, &salt, &wrapped, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return vault.Header{}, ErrNotVault
	}
	if err != nil {
		return vault.Header{}, ioErr(err)
	}
	if h.KDF, err = decodeKDF(kdf, salt); err != nil || rev < 1 {
		return vault.Header{}, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, err)
	}
	h.WrappedAccountKey, h.Rev = wrapped, uint64(rev)
	return h, nil
}
