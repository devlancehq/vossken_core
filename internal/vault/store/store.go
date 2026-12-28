// Package store is the vault file: one SQLite file per vault. It stores the
// header and sealed records, never a key, the Secret Key or a decrypted value.
//
// Every change is one transaction (BEGIN IMMEDIATE). The plaintext record
// columns only mirror the record AAD: every read rebuilds the AAD from them and
// opens the blob, so any edited column is TAMPERED.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Store is an open vault file. Safe for concurrent use.
type Store struct {
	db       *sql.DB
	path     string
	v        *vault.Vault
	deviceID string

	mu                sync.Mutex
	preMigration      string // copy to delete after a good unlock ("" = none)
	pendingCheckpoint bool   // a TRUNCATE checkpoint after a password change is still due
}

// testHook lets tests fail a named step. nil in production.
var testHook func(step string) error

// testKeyHook lets a test check that Create wipes the Secret Key on failure. nil in production.
var testKeyHook func(sk []byte)

func keyHook(sk []byte) {
	if testKeyHook != nil {
		testKeyHook(sk)
	}
}

func hook(step string) error {
	if testHook != nil {
		return testHook(step)
	}
	return nil
}

// Create makes a new vault file at path and returns it unlocked, with the raw
// Secret Key (returned only here). The file is created 0600 before SQLite
// touches it, an existing path is refused, and on failure the half-made files are
// removed.
func Create(path string, password []byte) (s *Store, secretKey []byte, err error) {
	if err := checkPath(path); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, nil, ErrExists
	}
	if err != nil {
		return nil, nil, ioErr(err)
	}
	_ = f.Close() // empty file, nothing written

	// sk is a local variable on purpose: `return nil, nil, err` clears the named
	// result before deferred functions run, so the wipe can't rely on it.
	var (
		db *sql.DB
		sk []byte
	)
	defer func() {
		if err != nil {
			if db != nil {
				_ = db.Close() // already failing
			}
			removeVaultFiles(path)
			crypto.Wipe(sk)
		}
	}()

	v, sk, err := vault.Create(password) // Argon2id (~1 s)
	if err != nil {
		return nil, nil, err
	}
	keyHook(sk)
	if db, err = openDB(path); err != nil {
		v.Lock()
		return nil, nil, err
	}
	deviceID := crypto.NewID()
	if err = createSchema(db, v.Header(), deviceID); err != nil {
		v.Lock()
		return nil, nil, err
	}
	// Write user_version into the main file now (see precheck).
	if err = checkpoint(db); err != nil {
		v.Lock()
		return nil, nil, err
	}
	return &Store{db: db, path: path, v: v, deviceID: deviceID}, sk, nil
}

func createSchema(db *sql.DB, h vault.Header, deviceID string, records ...vault.SealedRecord) error {
	return createSchemaWith(db, h, deviceID, newFile{records: records, dirty: true})
}

// newFile is the content of a new vault file besides its header.
type newFile struct {
	records    []vault.SealedRecord
	dirty      bool       // true for local records, false for rows from the server
	sync       *SyncState // nil = offline
	quarantine []Quarantined
}

func createSchemaWith(db *sql.DB, h vault.Header, deviceID string, f newFile) error {
	rev, err := revInt64(h.Rev) // a restored header comes from a backup file
	if err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return ioErr(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schemaV1); err != nil {
		return ioErr(err)
	}
	for _, step := range migrations {
		if err := step(tx); err != nil {
			return ioErr(err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO header (id, vault_id, kdf, salt, wrapped_account_key, header_rev)
		VALUES (1, ?, ?, ?, ?, ?)`, h.VaultID, encodeKDF(h.KDF), h.KDF.Salt, h.WrappedAccountKey, rev); err != nil {
		return ioErr(err)
	}
	if _, err := tx.Exec(`INSERT INTO sync_state (id, device_id, mode) VALUES (1, ?, 'offline')`, deviceID); err != nil {
		return ioErr(err)
	}
	if f.sync != nil {
		if err := setOnline(tx, *f.sync); err != nil {
			return err
		}
	}
	for _, sr := range f.records {
		if err := writeRow(tx, sr, f.dirty); err != nil {
			return err
		}
	}
	for _, q := range f.quarantine {
		if err := quarantine(tx, q); err != nil {
			return err
		}
	}
	if err := hook("schema"); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", latestFormat())); err != nil {
		return ioErr(err)
	}
	if err := tx.Commit(); err != nil {
		return ioErr(err)
	}
	return nil
}

// removeVaultFiles removes a half-made vault file and its SQLite side files.
func removeVaultFiles(path string) {
	for _, p := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		_ = os.Remove(p) // best effort
	}
}

// Open opens an existing vault file, locked. A file that isn't a vault, or is
// from a newer version, is refused; an older format is migrated now. Open never
// creates a file.
func Open(path string) (*Store, error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, ErrNoVault
	case err != nil:
		return nil, ioErr(err)
	case !fi.Mode().IsRegular():
		return nil, ErrBadPath
	}
	if err := precheck(path); err != nil {
		return nil, err
	}
	db, err := openDB(path)
	if err != nil {
		return nil, err
	}
	s, err := openWith(db, path)
	if err != nil {
		_ = db.Close() // already failing
		return nil, err
	}
	return s, nil
}

func openWith(db *sql.DB, path string) (*Store, error) {
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return nil, ioErr(err)
	}
	switch {
	case version == 0:
		return nil, ErrNotVault
	case version > latestFormat():
		return nil, ErrNewer
	}
	s := &Store{db: db, path: path}
	if version < latestFormat() {
		pre, err := migrate(db, path, version)
		if err != nil {
			return nil, err
		}
		s.preMigration = pre
	}
	h, err := readHeader(db)
	if err != nil {
		return nil, err
	}
	if err := db.QueryRow("SELECT device_id FROM sync_state WHERE id = 1").Scan(&s.deviceID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotVault
		}
		return nil, ioErr(err)
	}
	if crypto.ValidateID(s.deviceID) != nil {
		return nil, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("bad device ID"))
	}
	if s.v, err = vault.Open(h); err != nil {
		return nil, err
	}
	return s, nil
}

// Vault returns the in-memory vault.
func (s *Store) Vault() *vault.Vault { return s.v }

// DeviceID is this file's device ID (new on create and restore).
func (s *Store) DeviceID() string { return s.deviceID }

// ChangeMark returns SQLite's data_version. It changes when another connection
// (the AutoFill sheet, a second process) commits to the file, not for this
// handle's own writes. Compare it with the previous value from the same handle.
// Needs no unlock. Known limit: if the connection is replaced, it jumps once.
func (s *Store) ChangeMark() (int64, error) {
	var v int64
	if err := s.db.QueryRow("PRAGMA data_version").Scan(&v); err != nil {
		return 0, ioErr(err)
	}
	return v, nil
}

// Unlock re-reads the header (another process may have changed the password),
// then unlocks.
func (s *Store) Unlock(password, secretKey []byte) error {
	h, err := readHeader(s.db)
	if err != nil {
		return err
	}
	if h.Rev > s.v.Header().Rev {
		if err := s.v.ApplyHeader(h); err != nil {
			return err
		}
	}
	if err := s.v.Unlock(password, secretKey); err != nil {
		return err
	}
	s.afterUnlock()
	return nil
}

// UnlockWithMasterKey is Unlock with a master key from biometric unlock.
func (s *Store) UnlockWithMasterKey(masterKey, secretKey []byte) error {
	h, err := readHeader(s.db)
	if err != nil {
		return err
	}
	if h.Rev > s.v.Header().Rev {
		if err := s.v.ApplyHeader(h); err != nil {
			return err
		}
	}
	if err := s.v.UnlockWithMasterKey(masterKey, secretKey); err != nil {
		return err
	}
	s.afterUnlock()
	return nil
}

// afterUnlock removes the pre-migration copy once every record opens.
func (s *Store) afterUnlock() {
	s.mu.Lock()
	pre := s.preMigration
	s.mu.Unlock()
	if pre != "" {
		if _, tampered, err := s.All(); err == nil && len(tampered) == 0 {
			if rmErr := os.Remove(pre); rmErr == nil || errors.Is(rmErr, os.ErrNotExist) {
				s.mu.Lock()
				s.preMigration = ""
				s.mu.Unlock()
			}
		}
	}
}

// Lock locks the vault; the file stays open.
func (s *Store) Lock() { s.v.Lock() }

// Close locks and closes the file.
func (s *Store) Close() error {
	s.v.Lock()
	return s.db.Close()
}

// Reading records

const selectRecord = "SELECT id, wrapped_key, blob, vv, deleted, modified_at, modified_by FROM records"

type scanner interface{ Scan(dest ...any) error }

// scanSealed rebuilds a SealedRecord from a row. A column that can't be parsed is tampering.
func scanSealed(r scanner) (vault.SealedRecord, error) {
	var (
		sr      vault.SealedRecord
		vv      string
		deleted int64
	)
	if err := r.Scan(&sr.Meta.ID, &sr.WrappedKey, &sr.Blob, &vv, &deleted, &sr.Meta.ModifiedAt, &sr.Meta.ModifiedBy); err != nil {
		return sr, err
	}
	parsed, err := vault.ParseVersionVector([]byte(vv))
	if err != nil || (deleted != 0 && deleted != 1) {
		return sr, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("bad record columns"))
	}
	sr.Meta.VersionVector, sr.Meta.Deleted = parsed, deleted == 1
	return sr, nil
}

// Get opens one record. Missing is NOT_FOUND and tampering is TAMPERED. Device
// records are NOT_FOUND too, so no item call can read or change one.
func (s *Store) Get(id string) (*vault.Record, error) {
	rec, err := s.getAny(id)
	if err == nil && rec.Kind == vault.RecordDevice {
		return nil, vault.ErrNotFound
	}
	return rec, err
}

func (s *Store) getAny(id string) (*vault.Record, error) {
	sr, err := scanSealed(s.db.QueryRow(selectRecord+" WHERE id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, vault.ErrNotFound
	}
	if err != nil {
		if vault.CodeOf(err) == vault.CodeTampered {
			return nil, err
		}
		return nil, ioErr(err)
	}
	return s.v.OpenRecord(sr)
}

// All opens every record, tombstones included. Records that fail to open are
// listed in tampered, so one damaged row doesn't hide the rest.
func (s *Store) All() (recs []*vault.Record, tampered []string, err error) {
	if s.v.IsLocked() {
		return nil, nil, vault.ErrLocked
	}
	rows, err := s.db.Query(selectRecord + " ORDER BY id")
	if err != nil {
		return nil, nil, ioErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		sr, err := scanSealed(rows)
		if err != nil && vault.CodeOf(err) != vault.CodeTampered {
			return nil, nil, ioErr(err)
		}
		var rec *vault.Record
		if err == nil {
			rec, err = s.v.OpenRecord(sr)
		}
		switch {
		case err == nil:
			recs = append(recs, rec)
		case vault.CodeOf(err) == vault.CodeTampered:
			tampered = append(tampered, sr.Meta.ID)
		default:
			return nil, nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, ioErr(err)
	}
	return recs, tampered, nil
}

// Tree builds the folder tree from all records that open.
func (s *Store) Tree() (*vault.Tree, []string, error) {
	recs, tampered, err := s.All()
	if err != nil {
		return nil, nil, err
	}
	return vault.NewTree(recs), tampered, nil
}

// Writing records

// Put writes sealed records in one transaction, all marked dirty. Each must be
// newer than the stored version, so a change made meanwhile by another process
// is never overwritten (ErrRecordChanged). A damaged stored row is never
// overwritten (TAMPERED). On error nothing is written.
func (s *Store) Put(srs ...vault.SealedRecord) error {
	if s.v.IsLocked() {
		return vault.ErrLocked
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ioErr(err)
	}
	defer tx.Rollback()
	for _, sr := range srs {
		stored, err := scanSealed(tx.QueryRow(selectRecord+" WHERE id = ?", sr.Meta.ID))
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case vault.CodeOf(err) == vault.CodeTampered:
			return err // damaged rows stay untouched (sync repairs them)
		case err != nil:
			return ioErr(err)
		default:
			// A damaged row is never overwritten, not even by a newer version.
			if _, err := s.v.OpenRecord(stored); err != nil {
				return err
			}
			if sr.Meta.VersionVector.Compare(stored.Meta.VersionVector) != vault.After {
				return vault.ErrRecordChanged
			}
		}
		if err := insertRecord(tx, sr); err != nil {
			return err
		}
		if err := hook("put"); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return ioErr(err)
	}
	s.retryCheckpoint()
	return nil
}

// Changes called by the C API. Each is one transaction.

// AddItem creates an item; its folder must exist.
func (s *Store) AddItem(it vault.Item) (string, error) {
	if it.FolderID != nil {
		if err := s.checkFolder(*it.FolderID); err != nil {
			return "", err
		}
	}
	sr, err := s.v.NewItem(s.deviceID, it)
	if err != nil {
		return "", err
	}
	return sr.Meta.ID, s.Put(sr)
}

// change reads, checks and writes one record in one transaction: the stored
// version must be rev, and the new version is built from this same read. If the
// record changed in between, ErrRecordChanged and nothing is written.
func (s *Store) change(id, rev string, build func(rec *vault.Record, tx *sql.Tx) (vault.SealedRecord, error)) error {
	if s.v.IsLocked() {
		return vault.ErrLocked
	}
	tx, err := s.db.Begin() // BEGIN IMMEDIATE: no other writer until commit
	if err != nil {
		return ioErr(err)
	}
	defer tx.Rollback()
	stored, err := scanSealed(tx.QueryRow(selectRecord+" WHERE id = ?", id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return vault.ErrNotFound
	case vault.CodeOf(err) == vault.CodeTampered:
		return err
	case err != nil:
		return ioErr(err)
	}
	rec, err := s.v.OpenRecord(stored)
	if err != nil {
		return err // damaged rows stay untouched
	}
	if rec.Kind == vault.RecordDevice {
		return vault.ErrNotFound // not an item
	}
	if vault.Rev(rec) != rev {
		return vault.ErrRecordChanged
	}
	if err := hook("change-read"); err != nil {
		return err
	}
	// build must read through tx: the pool has one connection and tx holds it, so
	// s.Get here would deadlock.
	sr, err := build(rec, tx)
	if err != nil {
		return err
	}
	if err := insertRecord(tx, sr); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return ioErr(err)
	}
	s.retryCheckpoint()
	return nil
}

// UpdateItem changes an item based on version rev. build gets the stored item
// from the same read and returns the new content.
func (s *Store) UpdateItem(id, rev string, build func(stored *vault.Item) (vault.Item, error)) error {
	return s.UpdateItemRemoving(id, rev, nil, build)
}

// UpdateItemRemoving is UpdateItem that also removes the read-only fields listed
// in removeReadOnly.
func (s *Store) UpdateItemRemoving(id, rev string, removeReadOnly []string, build func(stored *vault.Item) (vault.Item, error)) error {
	return s.change(id, rev, func(rec *vault.Record, tx *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind != vault.RecordItem {
			if rec.Kind == vault.RecordTombstone {
				return vault.SealedRecord{}, vault.ErrRecordDeleted
			}
			return vault.SealedRecord{}, vault.ErrWrongRecordKind
		}
		it, err := build(rec.Item)
		if err != nil {
			return vault.SealedRecord{}, err
		}
		if it.FolderID != nil {
			if err := s.checkFolderIn(tx, *it.FolderID); err != nil {
				return vault.SealedRecord{}, err
			}
		}
		return s.v.UpdateItemRemoving(s.deviceID, rec, it, removeReadOnly)
	})
}

// DuplicateItem copies item id into a new item named name, in one transaction.
// The copy goes into the original's folder if it still exists, else to the top
// level.
func (s *Store) DuplicateItem(id, name string) (string, vault.DuplicateSkips, error) {
	var none vault.DuplicateSkips
	if s.v.IsLocked() {
		return "", none, vault.ErrLocked
	}
	tx, err := s.db.Begin() // BEGIN IMMEDIATE
	if err != nil {
		return "", none, ioErr(err)
	}
	defer tx.Rollback()
	stored, err := scanSealed(tx.QueryRow(selectRecord+" WHERE id = ?", id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", none, vault.ErrNotFound
	case vault.CodeOf(err) == vault.CodeTampered:
		return "", none, err
	case err != nil:
		return "", none, ioErr(err)
	}
	rec, err := s.v.OpenRecord(stored)
	if err != nil {
		return "", none, err
	}
	var folderID *string
	if rec.Kind == vault.RecordItem && rec.Item.FolderID != nil {
		switch err := s.checkFolderIn(tx, *rec.Item.FolderID); vault.CodeOf(err) {
		case "":
			folderID = rec.Item.FolderID
		case vault.CodeNotFound, vault.CodeTampered: // orphan: top level, like the tree shows it
		default:
			return "", none, err
		}
	}
	sr, skips, err := s.v.DuplicateItem(s.deviceID, rec, name, folderID)
	if err != nil {
		return "", none, err
	}
	if err := insertRecord(tx, sr); err != nil {
		return "", none, err
	}
	if err := tx.Commit(); err != nil {
		return "", none, ioErr(err)
	}
	s.retryCheckpoint()
	return sr.Meta.ID, skips, nil
}

// DeleteItem deletes an item (or unsupported record) based on version rev.
// Folders use DeleteFolder.
func (s *Store) DeleteItem(id, rev string) error {
	return s.change(id, rev, func(rec *vault.Record, tx *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind == vault.RecordFolder {
			return vault.SealedRecord{}, vault.ErrWrongRecordKind
		}
		return s.v.DeleteRecord(s.deviceID, rec)
	})
}

// AddFolder creates a folder. The parent must exist and the name be free.
func (s *Store) AddFolder(name string, parentID *string) (string, error) {
	t, _, err := s.Tree()
	if err != nil {
		return "", err
	}
	if err := t.CheckFolderName(name, parentID, ""); err != nil {
		return "", err
	}
	sr, err := s.v.NewFolder(s.deviceID, vault.Folder{Name: name, ParentID: parentID})
	if err != nil {
		return "", err
	}
	return sr.Meta.ID, s.Put(sr)
}

// RenameFolder renames a folder based on version rev.
func (s *Store) RenameFolder(id, rev, name string) error {
	t, _, err := s.Tree()
	if err != nil {
		return err
	}
	if r := t.Record(id); r == nil || r.Kind != vault.RecordFolder {
		return vault.ErrNotFound
	} else if err := t.CheckFolderName(name, r.Folder.ParentID, id); err != nil {
		return err
	}
	return s.change(id, rev, func(rec *vault.Record, tx *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind != vault.RecordFolder {
			return vault.SealedRecord{}, vault.ErrNotFound
		}
		return s.v.UpdateFolder(s.deviceID, rec, vault.Folder{Name: name, ParentID: rec.Folder.ParentID})
	})
}

// Move moves a folder or item into newParentID (nil = top level) based on version rev.
func (s *Store) Move(id, rev string, newParentID *string) error {
	t, _, err := s.Tree()
	if err != nil {
		return err
	}
	if err := t.CheckMove(id, newParentID); err != nil {
		return err
	}
	return s.change(id, rev, func(rec *vault.Record, tx *sql.Tx) (vault.SealedRecord, error) {
		return s.moved(rec, newParentID)
	})
}

// moved seals rec with its parent changed to newParentID.
func (s *Store) moved(rec *vault.Record, newParentID *string) (vault.SealedRecord, error) {
	switch rec.Kind {
	case vault.RecordFolder:
		return s.v.UpdateFolder(s.deviceID, rec, vault.Folder{Name: rec.Folder.Name, ParentID: newParentID})
	case vault.RecordItem:
		return s.v.UpdateItem(s.deviceID, rec, vault.Item{Name: rec.Item.Name, FolderID: newParentID,
			Fields: editableFields(rec.Item.Fields)})
	}
	return vault.SealedRecord{}, vault.ErrNotFound
}

// MoveRecords moves several folders and items into target (nil = top level) in
// one transaction, all or nothing (see vault.MoveSelection). Only the top-most
// selected records are rewritten.
func (s *Store) MoveRecords(ids []string, target *string) (vault.MoveCounts, error) {
	t, damaged, err := s.Tree()
	if err != nil {
		return vault.MoveCounts{}, err
	}
	write, counts, err := t.MoveSelection(ids, damaged, target)
	if err != nil {
		return vault.MoveCounts{}, err
	}
	if err := hook("selection-planned"); err != nil {
		return vault.MoveCounts{}, err
	}
	srs := make([]vault.SealedRecord, 0, len(write))
	for _, id := range write {
		sr, err := s.moved(t.Record(id), target)
		if err != nil {
			return vault.MoveCounts{}, err
		}
		srs = append(srs, sr)
	}
	if err := s.Put(srs...); err != nil {
		return vault.MoveCounts{}, err
	}
	return counts, nil
}

// DeletePreview returns what DeleteRecords would remove, without writing.
func (s *Store) DeletePreview(ids []string) (vault.SelectionCounts, error) {
	t, damaged, err := s.Tree()
	if err != nil {
		return vault.SelectionCounts{}, err
	}
	_, counts, err := t.DeleteSelection(ids, damaged)
	return counts, err
}

// DeleteRecords deletes several folders and items, and everything inside the
// selected folders, in one transaction, all or nothing (see
// vault.DeleteSelection).
//
// Known limit: a record another process adds inside a selected folder between
// the plan and the write isn't deleted; it shows up at the top level.
func (s *Store) DeleteRecords(ids []string) (vault.SelectionCounts, error) {
	t, damaged, err := s.Tree()
	if err != nil {
		return vault.SelectionCounts{}, err
	}
	plan, counts, err := t.DeleteSelection(ids, damaged)
	if err != nil {
		return vault.SelectionCounts{}, err
	}
	if err := hook("selection-planned"); err != nil {
		return vault.SelectionCounts{}, err
	}
	srs := make([]vault.SealedRecord, 0, len(plan))
	for _, id := range plan {
		sr, err := s.v.DeleteRecord(s.deviceID, t.Record(id))
		if err != nil {
			return vault.SelectionCounts{}, err
		}
		srs = append(srs, sr)
	}
	if err := s.Put(srs...); err != nil {
		return vault.SelectionCounts{}, err
	}
	return counts, nil
}

// editableFields drops read-only fields; vault.UpdateItem keeps them in place.
func editableFields(fs []vault.Field) []vault.Field {
	out := make([]vault.Field, 0, len(fs))
	for _, f := range fs {
		if !f.IsReadOnly() {
			out = append(out, f)
		}
	}
	return out
}

// DeleteFolder deletes the folder and everything below it in one transaction.
func (s *Store) DeleteFolder(id string) (vault.DeleteCounts, error) {
	t, _, err := s.Tree()
	if err != nil {
		return vault.DeleteCounts{}, err
	}
	srs, counts, err := s.v.DeleteFolder(s.deviceID, t, id)
	if err != nil {
		return vault.DeleteCounts{}, err
	}
	return counts, s.Put(srs...)
}

func (s *Store) checkFolder(id string) error { return s.checkFolderIn(s.db, id) }

// checkFolderIn checks that id is a live folder, reading through q.
func (s *Store) checkFolderIn(q interface {
	QueryRow(string, ...any) *sql.Row
}, id string) error {
	sr, err := scanSealed(q.QueryRow(selectRecord+" WHERE id = ?", id))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return vault.ErrNotFound
	case err != nil:
		return err
	}
	rec, err := s.v.OpenRecord(sr)
	if err != nil {
		return err
	}
	if rec.Kind != vault.RecordFolder {
		return vault.ErrNotFound
	}
	return nil
}

// Password change

// ChangePassword re-wraps the account key under a new password and saves the new
// header in one transaction, then truncates the WAL so the old wrapped key is
// gone from the file.
func (s *Store) ChangePassword(newPassword []byte) error {
	return s.ChangePasswordPublishing(newPassword, nil)
}

// ChangePasswordPublishing is ChangePassword for a synced vault. publish (if not
// nil) sends the new header to the server before anything is saved here; if it
// fails, nothing changes. If the app stops after the server took the header but
// before the save, the old login key is refused and the user signs in with the
// new password (AdoptRemoteHeader).
func (s *Store) ChangePasswordPublishing(newPassword []byte, publish func(vault.Header) error) error {
	h, err := s.v.ChangePassword(newPassword) // Argon2id; writes nothing
	if err != nil {
		return err
	}
	if publish != nil {
		if err := publish(h); err != nil {
			return err
		}
		if err := hook("published"); err != nil {
			return err
		}
	}
	newRev, err := revInt64(h.Rev)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return ioErr(err)
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE header SET kdf = ?, salt = ?, wrapped_account_key = ?, header_rev = ?
		WHERE id = 1 AND header_rev = ?`, encodeKDF(h.KDF), h.KDF.Salt, h.WrappedAccountKey, newRev, newRev-1)
	if err != nil {
		return ioErr(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return vault.ErrConcurrentChange
	}
	if err := tx.Commit(); err != nil {
		return ioErr(err)
	}
	if err := s.v.ApplyHeader(h); err != nil {
		return err
	}
	s.mu.Lock()
	s.pendingCheckpoint = true
	s.mu.Unlock()
	s.retryCheckpoint()
	return nil
}

// retryCheckpoint runs a pending TRUNCATE checkpoint. If another process is busy,
// it is retried after the next write.
func (s *Store) retryCheckpoint() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pendingCheckpoint {
		return
	}
	var busy, logFrames, done int
	if err := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &done); err == nil && busy == 0 {
		s.pendingCheckpoint = false
	}
}

// insertRecord writes one row (insert or replace), marked dirty.
func insertRecord(tx *sql.Tx, sr vault.SealedRecord) error { return writeRow(tx, sr, true) }

// writeRow writes one row. dirty means not yet on the server: true for local
// changes, false for rows taken from the server.
func writeRow(tx *sql.Tx, sr vault.SealedRecord, dirty bool) error {
	deleted, d := 0, 0
	if sr.Meta.Deleted {
		deleted = 1
	}
	if dirty {
		d = 1
	}
	if _, err := tx.Exec(`INSERT INTO records (id, wrapped_key, blob, vv, deleted, modified_at, modified_by, dirty)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET wrapped_key = excluded.wrapped_key, blob = excluded.blob, vv = excluded.vv,
		  deleted = excluded.deleted, modified_at = excluded.modified_at, modified_by = excluded.modified_by,
		  dirty = excluded.dirty`,
		sr.Meta.ID, sr.WrappedKey, sr.Blob, sr.Meta.VersionVector.String(), deleted,
		sr.Meta.ModifiedAt, sr.Meta.ModifiedBy, d); err != nil {
		return ioErr(err)
	}
	return nil
}

// Sealed returns every row that opens, for export, plus the IDs of damaged rows.
// Device records are left out, so a restore can't bring old ones back.
func (s *Store) Sealed() (good []vault.SealedRecord, damaged []string, err error) {
	if s.v.IsLocked() {
		return nil, nil, vault.ErrLocked
	}
	rows, err := s.db.Query(selectRecord + " ORDER BY id")
	if err != nil {
		return nil, nil, ioErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		sr, err := scanSealed(rows)
		if err != nil && vault.CodeOf(err) != vault.CodeTampered {
			return nil, nil, ioErr(err)
		}
		var rec *vault.Record
		if err == nil {
			rec, err = s.v.OpenRecord(sr)
		}
		switch {
		case err == nil && rec.Kind == vault.RecordDevice:
		case err == nil:
			good = append(good, sr)
		case vault.CodeOf(err) == vault.CodeTampered:
			damaged = append(damaged, sr.Meta.ID)
		default:
			return nil, nil, err
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, ioErr(err)
	}
	return good, damaged, nil
}

// CreateFromBackup writes a new vault file at path from a restored backup: the
// backup's header (so its password and Secret Key keep working), a new device ID,
// sync off, and the verified records, in one transaction. Same file rules as
// Create.
func CreateFromBackup(path string, v *vault.Vault, records []vault.SealedRecord) (s *Store, err error) {
	if err := checkPath(path); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, ErrExists
	}
	if err != nil {
		return nil, ioErr(err)
	}
	_ = f.Close() // empty file, nothing written
	var db *sql.DB
	defer func() {
		if err != nil {
			if db != nil {
				_ = db.Close() // already failing
			}
			removeVaultFiles(path)
		}
	}()
	if db, err = openDB(path); err != nil {
		return nil, err
	}
	deviceID := crypto.NewID()
	if err = createSchema(db, v.Header(), deviceID, records...); err != nil {
		return nil, err
	}
	if err = checkpoint(db); err != nil {
		return nil, err
	}
	return &Store{db: db, path: path, v: v, deviceID: deviceID}, nil
}

// revInt64 converts a header revision for SQLite. A value outside 1…MaxInt64
// (only from a crafted backup) is refused.
func revInt64(rev uint64) (int64, error) {
	if rev < 1 || rev > math.MaxInt64 {
		return 0, vault.NewError(vault.CodeTampered, vault.ErrTampered.Msg, errors.New("header revision out of range"))
	}
	return int64(rev), nil
}

// AddItemWithPasskey creates an item holding a new passkey.
func (s *Store) AddItemWithPasskey(it vault.Item, pk vault.Field) (string, error) {
	if it.FolderID != nil {
		if err := s.checkFolder(*it.FolderID); err != nil {
			return "", err
		}
	}
	sr, err := s.v.NewItemWithPasskey(s.deviceID, it, pk)
	if err != nil {
		return "", err
	}
	return sr.Meta.ID, s.Put(sr)
}

// AddPasskeyToItem adds a passkey to item id (version rev) in one transaction.
// replace means the user confirmed replacing the one for the same site and user.
func (s *Store) AddPasskeyToItem(id, rev string, pk vault.Field, replace bool) error {
	return s.change(id, rev, func(rec *vault.Record, _ *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind == vault.RecordTombstone {
			return vault.SealedRecord{}, vault.ErrRecordDeleted
		}
		return s.v.AddPasskeyToItem(s.deviceID, rec, pk, replace)
	})
}

// ReplaceField swaps a confirmed Android app link into item id at rev.
func (s *Store) ReplaceField(id, rev string, nf vault.Field) error {
	return s.change(id, rev, func(rec *vault.Record, _ *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind == vault.RecordTombstone {
			return vault.SealedRecord{}, vault.ErrRecordDeleted
		}
		return s.v.ReplaceField(s.deviceID, rec, nf)
	})
}

// AddFieldToItem appends a new Android app link to item id at rev.
func (s *Store) AddFieldToItem(id, rev string, nf vault.Field) error {
	return s.change(id, rev, func(rec *vault.Record, _ *sql.Tx) (vault.SealedRecord, error) {
		if rec.Kind == vault.RecordTombstone {
			return vault.SealedRecord{}, vault.ErrRecordDeleted
		}
		return s.v.AddFieldToItem(s.deviceID, rec, nf)
	})
}
