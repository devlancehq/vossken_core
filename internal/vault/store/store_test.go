package store

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/vault"
)

var (
	pw1 = []byte("correct horse battery staple")
	pw2 = []byte("another long password")
)

func newStore(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.vault")
	s, sk, err := Create(path, pw1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path, sk
}

func mustOpen(t *testing.T, path string, sk []byte, pw []byte) *Store {
	t.Helper()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if pw != nil {
		if err := s.Unlock(pw, sk); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// rawDB opens the file with plain go-sqlite3 (no checks) to simulate
// someone editing the file outside Vossken.
func rawDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func exec1(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func TestCreateOpenUnlockRoundTrip(t *testing.T) {
	s, path, sk := newStore(t)
	fid, err := s.AddFolder("Work", nil)
	if err != nil {
		t.Fatal(err)
	}
	iid, err := s.AddItem(vault.Item{Name: "GitLab", FolderID: &fid, Fields: []vault.Field{
		{Kind: vault.FieldPassword, Label: "Password", Value: "hunter2-hunter2"}}})
	if err != nil {
		t.Fatal(err)
	}
	devID := s.DeviceID()
	s.Close()

	s2 := mustOpen(t, path, sk, nil)
	if !s2.Vault().IsLocked() || s2.DeviceID() != devID {
		t.Fatal("reopened vault must be locked and keep its device ID")
	}
	if _, err := s2.Get(iid); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("Get while locked: %v", err)
	}
	if err := s2.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	rec, err := s2.Get(iid)
	if err != nil || rec.Item.Name != "GitLab" || *rec.Item.FolderID != fid || rec.Item.Fields[0].Value != "hunter2-hunter2" {
		t.Fatalf("item: %+v %v", rec, err)
	}
	tr, tampered, err := s2.Tree()
	if err != nil || len(tampered) != 0 || len(tr.ListTree()) != 1 {
		t.Fatalf("tree: %v %v", tampered, err)
	}
	if err := s2.Unlock(pw2, sk); CodeOfIs(err) != vault.CodeInvalidArgument {
		t.Fatalf("unlock twice: %v", err)
	}
	s2.Lock()
	if err := s2.Unlock(pw2, sk); !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
}

func CodeOfIs(err error) vault.Code { return vault.CodeOf(err) }

// revOf returns the current rev of a record (what the app gets from a view).
func revOf(t testing.TB, s *Store, id string) string {
	t.Helper()
	rec, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Rev(rec)
}

// setTo is an UpdateItem build function that ignores the stored item.
func setTo(it vault.Item) func(*vault.Item) (vault.Item, error) {
	return func(*vault.Item) (vault.Item, error) { return it, nil }
}

func TestStoredFormat(t *testing.T) {
	s, path, _ := newStore(t)
	if _, err := s.AddItem(vault.Item{Name: "x"}); err != nil {
		t.Fatal(err)
	}
	db := rawDB(t, path)
	var kdf, vaultID, device, mode, vv, modBy string
	var rev, version, dirty int
	if err := db.QueryRow("SELECT kdf, vault_id, header_rev FROM header").Scan(&kdf, &vaultID, &rev); err != nil {
		t.Fatal(err)
	}
	if kdf != `{"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}` || vaultID != s.Vault().Header().VaultID || rev != 1 {
		t.Fatalf("header: %s %s %d", kdf, vaultID, rev)
	}
	db.QueryRow("SELECT device_id, mode FROM sync_state").Scan(&device, &mode)
	db.QueryRow("PRAGMA user_version").Scan(&version)
	if device != s.DeviceID() || mode != "offline" || version != latestFormat() {
		t.Fatalf("sync_state %s %s, version %d", device, mode, version)
	}
	db.QueryRow("SELECT vv, modified_by, dirty FROM records").Scan(&vv, &modBy, &dirty)
	if vv != `{"`+s.DeviceID()+`":1}` || modBy != s.DeviceID() || dirty != 1 {
		t.Fatalf("record row: %s %s %d", vv, modBy, dirty)
	}
}

func TestFileMode0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	s, path, _ := newStore(t)
	if _, err := s.AddItem(vault.Item{Name: "x"}); err != nil { // make sure -wal / -shm exist
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(p), err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o, want 600", filepath.Base(p), fi.Mode().Perm())
		}
	}
}

func TestSettingsAreVerified(t *testing.T) {
	s, path, _ := newStore(t)
	if err := verifySettings(s.db); err != nil {
		t.Fatalf("our connection: %v", err)
	}
	// A connection without our DSN / hook must be refused.
	plain, err := sql.Open("sqlite3", "file:"+path+"?_journal_mode=DELETE")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	s.Close()
	if err := verifySettings(plain); vault.CodeOf(err) != vault.CodeInternal {
		t.Fatalf("plain connection accepted: %v", err)
	}
}

func TestPathChecks(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "exists.vault")
	os.WriteFile(existing, []byte("keep me"), 0o600)
	if _, _, err := Create(existing, pw1); !errors.Is(err, ErrExists) {
		t.Fatalf("existing: %v", err)
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep me" {
		t.Fatal("existing file was changed")
	}
	for _, p := range []string{"", filepath.Join(dir, "a?b"), filepath.Join(dir, "a#b"), "a\x00b"} {
		if _, _, err := Create(p, pw1); !errors.Is(err, ErrBadPath) {
			t.Errorf("Create(%q): %v", p, err)
		}
		if _, err := Open(p); !errors.Is(err, ErrBadPath) {
			t.Errorf("Open(%q): %v", p, err)
		}
	}
	missing := filepath.Join(dir, "missing.vault")
	if _, err := Open(missing); !errors.Is(err, ErrNoVault) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Open created a file")
	}
	if _, err := Open(dir); !errors.Is(err, ErrBadPath) {
		t.Fatalf("directory: %v", err)
	}
	// A '%' in the path must not be decoded as a URI escape.
	pct := filepath.Join(dir, "100%25.vault")
	s, _, err := Create(pct, pw1)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if _, err := os.Stat(pct); err != nil {
		t.Fatalf("file with %% in its name: %v", err)
	}
}

func TestCreateRemovesHalfMadeFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "half.vault")
	testHook = func(step string) error {
		if step == "schema" {
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if _, _, err := Create(path, pw1); err == nil {
		t.Fatal("Create succeeded despite the failure")
	}
	testHook = nil
	// Weak password: refused before Argon2id; nothing left either.
	if _, _, err := Create(path, []byte("short")); !errors.Is(err, vault.ErrPasswordTooShort) {
		t.Fatalf("short password: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}

func TestFormatChecks(t *testing.T) {
	dir := t.TempDir()

	// Newer format.
	_, path, _ := newStore(t)
	exec1(t, rawDB(t, path), "PRAGMA user_version = 99")
	if _, err := Open(path); !errors.Is(err, ErrNewer) {
		t.Fatalf("newer: %v", err)
	}

	// A foreign SQLite database.
	foreign := filepath.Join(dir, "foreign.db")
	db := rawDB(t, foreign)
	exec1(t, db, "CREATE TABLE notes (x TEXT)")
	db.Close()
	if _, err := Open(foreign); !errors.Is(err, ErrNotVault) {
		t.Fatalf("foreign db: %v", err)
	}

	// Not a database at all.
	junk := filepath.Join(dir, "junk.vault")
	os.WriteFile(junk, bytes.Repeat([]byte("not sqlite "), 500), 0o600)
	if _, err := Open(junk); !errors.Is(err, ErrNotVault) {
		t.Fatalf("junk: %v", err)
	}

	// Right version but header missing.
	_, path2, _ := newStore(t)
	exec1(t, rawDB(t, path2), "DELETE FROM header")
	if _, err := Open(path2); !errors.Is(err, ErrNotVault) {
		t.Fatalf("no header: %v", err)
	}

	// Non-canonical kdf JSON → TAMPERED.
	_, path3, _ := newStore(t)
	exec1(t, rawDB(t, path3), `UPDATE header SET kdf = '{"alg":"argon2id", "memoryKiB":65536,"threads":4,"time":3}'`)
	if _, err := Open(path3); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("kdf with a space: %v", err)
	}
}

func TestDecodeKDF(t *testing.T) {
	good := `{"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}`
	if p, err := decodeKDF(good, []byte("0123456789abcdef")); err != nil || p.MemoryKiB != 65536 || p.Threads != 4 || p.Time != 3 {
		t.Fatalf("good: %+v %v", p, err)
	}
	for _, bad := range []string{
		`{"alg":"argon2id","memoryKiB":65536,"threads":4}`,
		`{"memoryKiB":65536,"alg":"argon2id","threads":4,"time":3}`,
		`{"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3,"x":1}`,
		`{"ALG":"argon2id","memoryKiB":65536,"threads":4,"time":3}`,
		`{"alg":"argon2id","memoryKiB":65536.0,"threads":4,"time":3}`,
		`{"alg":"argon2id","memoryKiB":65536,"threads":400,"time":3}`,
		`{"alg":"argon2id","alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}`,
		good + " ", good + "{}", "",
	} {
		if _, err := decodeKDF(bad, nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Edited columns in the file → TAMPERED for that record; the rest still opens.
func TestStoreTamper(t *testing.T) {
	s, path, _ := newStore(t)
	ids := make([]string, 0, 12)
	for i := range 12 {
		id, err := s.AddItem(vault.Item{Name: "item " + strconv.Itoa(i)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	// An older version of ids[0] for the "old blob back" case.
	var oldBlob []byte
	db := rawDB(t, path)
	db.QueryRow("SELECT blob FROM records WHERE id = ?", ids[0]).Scan(&oldBlob)
	if err := s.UpdateItem(ids[0], revOf(t, s, ids[0]), setTo(vault.Item{Name: "edited"})); err != nil {
		t.Fatal(err)
	}
	other := s.DeviceID()[:31] + "0"
	if other == s.DeviceID() {
		other = s.DeviceID()[:31] + "1"
	}
	edits := []string{
		`UPDATE records SET blob = ? WHERE id = '` + ids[0] + `'`,                                                                    // old blob back (arg)
		`UPDATE records SET vv = '{"` + s.DeviceID() + `":9}' WHERE id = '` + ids[1] + `'`,                                           // vv
		`UPDATE records SET vv = '{ "` + s.DeviceID() + `":1}' WHERE id = '` + ids[2] + `'`,                                          // non-canonical vv
		`UPDATE records SET deleted = 1 WHERE id = '` + ids[3] + `'`,                                                                 // deleted
		`UPDATE records SET modified_at = '2030-01-01T00:00:00Z' WHERE id = '` + ids[4] + `'`,                                        // modified_at
		`UPDATE records SET modified_by = '` + other + `' WHERE id = '` + ids[5] + `'`,                                               // modified_by
		`UPDATE records SET blob = (SELECT blob FROM records WHERE id = '` + ids[7] + `') WHERE id = '` + ids[6] + `'`,               // swap blob
		`UPDATE records SET wrapped_key = (SELECT wrapped_key FROM records WHERE id = '` + ids[9] + `') WHERE id = '` + ids[8] + `'`, // swap key
		`UPDATE records SET blob = substr(blob, 1, length(blob) - 1) WHERE id = '` + ids[10] + `'`,                                   // truncated
	}
	exec1(t, db, edits[0], oldBlob)
	for _, q := range edits[1:] {
		exec1(t, db, q)
	}
	tamperedIDs := []string{ids[0], ids[1], ids[2], ids[3], ids[4], ids[5], ids[6], ids[8], ids[10]}
	for _, id := range tamperedIDs {
		if _, err := s.Get(id); vault.CodeOf(err) != vault.CodeTampered {
			t.Errorf("%s: %v", id[:6], err)
		}
	}
	recs, tampered, err := s.All()
	if err != nil || len(tampered) != len(tamperedIDs) || len(recs) != 12-len(tamperedIDs) {
		t.Fatalf("All: %d ok, tampered %d, %v", len(recs), len(tampered), err)
	}
	// Moving a row to another ID.
	exec1(t, db, `UPDATE records SET id = '`+strings.Repeat("f", 32)+`' WHERE id = '`+ids[11]+`'`)
	if _, err := s.Get(strings.Repeat("f", 32)); vault.CodeOf(err) != vault.CodeTampered {
		t.Errorf("moved row: %v", err)
	}
}

// A write based on an outdated record is refused, not silently applied.
func TestPutRefusesStaleWrite(t *testing.T) {
	s, _, _ := newStore(t)
	id, _ := s.AddItem(vault.Item{Name: "v1"})
	old, _ := s.Get(id) // vv {dev:1}
	for _, name := range []string{"v2", "v3"} {
		if err := s.UpdateItem(id, revOf(t, s, id), setTo(vault.Item{Name: name})); err != nil { // vv {dev:3}
			t.Fatal(err)
		}
	}
	otherDevice := strings.Repeat("0", 31) + "1"
	// Stored vv is {dev:3}. Stale writes built from the {dev:1} copy:
	cases := map[string]string{
		"equal":      s.DeviceID(), // bumped twice → {dev:3}, same as stored
		"before":     s.DeviceID(), // {dev:2}, older than stored
		"concurrent": otherDevice,  // {dev:1, other:1}, neither before nor after
	}
	for name, device := range cases {
		stale, err := s.Vault().UpdateItem(device, old, vault.Item{Name: "from old copy: " + name})
		if err != nil {
			t.Fatal(err)
		}
		if name == "equal" {
			again, _ := s.Vault().OpenRecord(stale)
			stale, _ = s.Vault().UpdateItem(device, again, vault.Item{Name: "from old copy: equal"})
		}
		if err := s.Put(stale); !errors.Is(err, vault.ErrRecordChanged) || vault.CodeOf(err) != vault.CodeConflict {
			t.Errorf("%s: stale put: %v", name, err)
		}
	}
	if rec, _ := s.Get(id); rec.Item.Name != "v3" {
		t.Fatalf("stale write applied: %s", rec.Item.Name)
	}
}

// Folder delete is one transaction: a failure in the middle changes nothing.
func TestDeleteFolderAtomic(t *testing.T) {
	s, _, _ := newStore(t)
	root, _ := s.AddFolder("Root", nil)
	sub, _ := s.AddFolder("Sub", &root)
	for i := range 4 {
		f := root
		if i%2 == 1 {
			f = sub
		}
		if _, err := s.AddItem(vault.Item{Name: "i" + strconv.Itoa(i), FolderID: &f}); err != nil {
			t.Fatal(err)
		}
	}
	n := 0
	testHook = func(step string) error {
		if step == "put" {
			if n++; n == 3 {
				return errors.New("injected")
			}
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if _, err := s.DeleteFolder(root); err == nil {
		t.Fatal("delete succeeded despite the failure")
	}
	testHook = nil
	recs, _, _ := s.All()
	for _, r := range recs {
		if r.Kind == vault.RecordTombstone {
			t.Fatal("partial delete: a tombstone was written")
		}
	}
	counts, err := s.DeleteFolder(root)
	if err != nil || counts.Folders != 2 || counts.Items != 4 {
		t.Fatalf("delete: %+v %v", counts, err)
	}
	tr, _, _ := s.Tree()
	if len(tr.ListTree()) != 0 {
		t.Fatal("folders still listed")
	}
}

func TestFolderOps(t *testing.T) {
	s, _, _ := newStore(t)
	a, _ := s.AddFolder("A", nil)
	b, _ := s.AddFolder("B", nil)
	if _, err := s.AddFolder("a", nil); !errors.Is(err, vault.ErrFolderNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	if err := s.RenameFolder(a, revOf(t, s, a), "a"); err != nil {
		t.Fatalf("rename to other case: %v", err)
	}
	if err := s.Move(a, revOf(t, s, a), &b); err != nil {
		t.Fatal(err)
	}
	if err := s.Move(b, revOf(t, s, b), &a); !errors.Is(err, vault.ErrMoveIntoItself) {
		t.Fatalf("move into descendant: %v", err)
	}
	item, _ := s.AddItem(vault.Item{Name: "x"})
	if err := s.Move(item, revOf(t, s, item), &a); err != nil {
		t.Fatal(err)
	}
	if rec, _ := s.Get(item); *rec.Item.FolderID != a {
		t.Fatal("item not moved")
	}
	missing := strings.Repeat("e", 32)
	if _, err := s.AddItem(vault.Item{Name: "y", FolderID: &missing}); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("item in missing folder: %v", err)
	}
	if err := s.DeleteItem(a, revOf(t, s, a)); !errors.Is(err, vault.ErrWrongRecordKind) {
		t.Fatalf("DeleteItem on a folder: %v", err)
	}
}

// After a password change the old wrapped account key is in neither the
// file nor the WAL, the old password fails and the new one works.
func TestChangePasswordOldKeyGone(t *testing.T) {
	s, path, sk := newStore(t)
	for i := range 20 {
		s.AddItem(vault.Item{Name: "filler " + strconv.Itoa(i)})
	}
	oldWrapped := s.Vault().Header().WrappedAccountKey
	if err := s.ChangePassword(pw2); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal"} {
		b, _ := os.ReadFile(p)
		if bytes.Contains(b, oldWrapped) {
			t.Errorf("old wrapped account key still in %s", filepath.Base(p))
		}
		if bytes.Contains(b, oldWrapped[1:25]) { // its nonce alone
			t.Errorf("old wrapped key nonce still in %s", filepath.Base(p))
		}
	}
	s.Close()
	s2 := mustOpen(t, path, sk, nil)
	if err := s2.Unlock(pw1, sk); !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatalf("old password: %v", err)
	}
	if err := s2.Unlock(pw2, sk); err != nil {
		t.Fatalf("new password: %v", err)
	}
}

// Another handle (e.g. the AutoFill extension) changed the password: Unlock
// re-reads the header.
func TestUnlockSeesHeaderChangedElsewhere(t *testing.T) {
	s, path, sk := newStore(t)
	other := mustOpen(t, path, sk, nil) // locked, old header in memory
	if err := s.ChangePassword(pw2); err != nil {
		t.Fatal(err)
	}
	if err := other.Unlock(pw2, sk); err != nil {
		t.Fatalf("unlock with the new password on the other handle: %v", err)
	}
	// And a password change based on a stale header is refused.
	if err := other.ChangePassword([]byte("third password!!")); err != nil {
		t.Fatalf("change on fresh header: %v", err)
	}
	if err := s.ChangePassword([]byte("fourth password!!")); !errors.Is(err, vault.ErrConcurrentChange) {
		t.Fatalf("change on stale header: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Migrations

// withMigrations adds test steps after this build's real ones (a file made by newStore before
// the call is at the real latest format, so they run on its next Open).
func withMigrations(t *testing.T, steps ...func(*sql.Tx) error) {
	t.Helper()
	orig := migrations
	migrations = append(slices.Clone(orig), steps...)
	t.Cleanup(func() { migrations = orig })
}

func TestMigrationRuns(t *testing.T) {
	_, path, sk := newStore(t)
	withMigrations(t, func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE migrated (x INTEGER)")
		return err
	})
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	pre := fmt.Sprintf("%s.pre-v%d", path, latestFormat()-1)
	fi, err := os.Stat(pre)
	if err != nil {
		t.Fatalf("no pre-migration copy: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("pre-migration copy mode %o", fi.Mode().Perm())
	}
	var v int
	s.db.QueryRow("PRAGMA user_version").Scan(&v)
	if v != latestFormat() {
		t.Fatalf("user_version %d", v)
	}
	if err := s.Unlock(pw1, sk); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pre); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("pre-migration copy not removed after a good unlock")
	}
}

func TestMigrationFailureKeepsCopy(t *testing.T) {
	_, path, _ := newStore(t)
	withMigrations(t, func(tx *sql.Tx) error {
		tx.Exec("CREATE TABLE half (x INTEGER)")
		return errors.New("injected")
	})
	if _, err := Open(path); err == nil {
		t.Fatal("Open succeeded")
	}
	from := latestFormat() - 1
	if _, err := os.Stat(fmt.Sprintf("%s.pre-v%d", path, from)); err != nil {
		t.Fatal("pre-migration copy missing after a failure")
	}
	db := rawDB(t, path)
	var v, n int
	db.QueryRow("PRAGMA user_version").Scan(&v)
	db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'half'").Scan(&n)
	if v != from || n != 0 {
		t.Fatalf("half-applied migration: version %d, table %d", v, n)
	}
}

// ---------------------------------------------------------------------------
// Child-process tests: crash, two writers, killed migration.

const helperEnv = "VOSSKEN_STORE_HELPER"

func TestHelperProcess(t *testing.T) {
	mode := os.Getenv(helperEnv)
	if mode == "" {
		t.Skip("helper process only")
	}
	path := os.Getenv("VAULT_PATH")
	sk, _ := hex.DecodeString(os.Getenv("VAULT_SK"))
	fail := func(err error) { fmt.Fprintln(os.Stderr, "ERROR:", err); os.Exit(1) }
	switch mode {
	case "write":
		s, err := Open(path)
		if err != nil {
			fail(err)
		}
		if err := s.Unlock(pw1, sk); err != nil {
			fail(err)
		}
		n, _ := strconv.Atoi(os.Getenv("N"))
		for i := 0; n == 0 || i < n; i++ {
			id, err := s.AddItem(vault.Item{Name: os.Getenv("TAG") + strconv.Itoa(i)})
			if err != nil {
				fail(err)
			}
			fmt.Println("committed", id) // only after the commit returned
		}
		s.Close()
		os.Exit(0)
	case "migrate-hang":
		migrations = append(migrations, func(tx *sql.Tx) error {
			if _, err := tx.Exec("CREATE TABLE half (x INTEGER)"); err != nil {
				return err
			}
			fmt.Println("in-step")
			time.Sleep(time.Hour)
			return nil
		})
		Open(path)
		os.Exit(0)
	}
}

func helper(t *testing.T, mode, path string, sk []byte, env ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), helperEnv+"="+mode, "VAULT_PATH="+path, "VAULT_SK="+hex.EncodeToString(sk))
	cmd.Env = append(cmd.Env, env...)
	return cmd
}

// Crash test: a writer killed with SIGKILL mid-stream leaves a consistent
// file containing every commit it reported.
func TestCrashKeepsReportedCommits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL")
	}
	s, path, sk := newStore(t)
	s.Close()
	cmd := helper(t, "write", path, sk, "N=0", "TAG=crash")
	out, _ := cmd.StdoutPipe()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var committed []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) == 2 && f[0] == "committed" {
			committed = append(committed, f[1])
		}
		if len(committed) == 40 {
			cmd.Process.Signal(syscall.SIGKILL)
			break
		}
	}
	cmd.Wait()
	if len(committed) < 40 {
		t.Fatalf("child reported only %d commits: %s", len(committed), stderr.String())
	}
	s2 := mustOpen(t, path, sk, pw1)
	if err := checkIntegrity(s2.db); err != nil {
		t.Fatalf("integrity after crash: %v", err)
	}
	for _, id := range committed {
		if _, err := s2.Get(id); err != nil {
			t.Fatalf("reported commit %s missing: %v", id[:8], err)
		}
	}
}

// Two processes writing at the same time: no lock errors, nothing lost.
func TestTwoProcessesWriting(t *testing.T) {
	s, path, sk := newStore(t)
	s.Close()
	const n = 200
	var cmds []*exec.Cmd
	var errs []*bytes.Buffer
	for _, tag := range []string{"a", "b"} {
		cmd := helper(t, "write", path, sk, "N="+strconv.Itoa(n), "TAG="+tag)
		var e bytes.Buffer
		cmd.Stderr, cmd.Stdout = &e, nil
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		cmds, errs = append(cmds, cmd), append(errs, &e)
	}
	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			t.Fatalf("writer %d failed: %v\n%s", i, err, errs[i].String())
		}
	}
	s2 := mustOpen(t, path, sk, pw1)
	recs, tampered, err := s2.All()
	if err != nil || len(tampered) != 0 || len(recs) != 2*n {
		t.Fatalf("%d records, %d tampered, %v", len(recs), len(tampered), err)
	}
}

// A migration killed in the middle leaves the file at the old version.
func TestKilledMigrationLeavesOldVersion(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("SIGKILL")
	}
	s, path, sk := newStore(t)
	s.AddItem(vault.Item{Name: "before migration"})
	s.Close()
	cmd := helper(t, "migrate-hang", path, sk)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(out)
	for sc.Scan() && sc.Text() != "in-step" {
	}
	cmd.Process.Signal(syscall.SIGKILL)
	cmd.Wait()

	s2 := mustOpen(t, path, sk, pw1) // this build's latest format, without the test step
	var v, n int
	s2.db.QueryRow("PRAGMA user_version").Scan(&v)
	s2.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name = 'half'").Scan(&n)
	if v != latestFormat() || n != 0 {
		t.Fatalf("after kill: version %d, half table %d", v, n)
	}
	if err := checkIntegrity(s2.db); err != nil {
		t.Fatal(err)
	}
	recs, _, _ := s2.All()
	if len(recs) != 1 {
		t.Fatalf("records after kill: %d", len(recs))
	}
}

// Foreign, empty and short files are refused before SQLite sees them:
// bytes and mtime stay exactly the same.
func TestPrecheckLeavesForeignFilesUntouched(t *testing.T) {
	dir := t.TempDir()
	foreignDB := filepath.Join(dir, "foreign.db")
	db := rawDB(t, foreignDB)
	exec1(t, db, "PRAGMA journal_mode = DELETE")
	exec1(t, db, "CREATE TABLE notes (x TEXT)")
	exec1(t, db, "INSERT INTO notes VALUES ('hello')")
	db.Close()

	zeroVersion := filepath.Join(dir, "zero.vault") // a Vossken file with user_version 0
	s, _, err := Create(zeroVersion, pw1)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	raw := rawDB(t, zeroVersion)
	exec1(t, raw, "PRAGMA user_version = 0")
	raw.Close()
	os.Remove(zeroVersion + "-wal")
	os.Remove(zeroVersion + "-shm")

	files := map[string][]byte{
		"empty":    {},
		"short":    []byte("SQLite format 3\x00 but cut"),
		"junk":     bytes.Repeat([]byte("not sqlite "), 500),
		"magic99":  append([]byte("SQLite format 3\x00"), make([]byte, 84)...), // header only, version 0
		"textfile": []byte(strings.Repeat("hello world\n", 20)),
	}
	paths := []string{foreignDB, zeroVersion}
	for name, content := range files {
		p := filepath.Join(dir, name)
		os.WriteFile(p, content, 0o600)
		paths = append(paths, p)
	}
	old := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, p := range paths {
		os.Chtimes(p, old, old)
		before, _ := os.ReadFile(p)
		if _, err := Open(p); !errors.Is(err, ErrNotVault) {
			t.Errorf("%s: %v", filepath.Base(p), err)
		}
		after, _ := os.ReadFile(p)
		fi, _ := os.Stat(p)
		if !bytes.Equal(before, after) || !fi.ModTime().Equal(old) {
			t.Errorf("%s was changed by Open", filepath.Base(p))
		}
		for _, side := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Stat(p + side); err == nil {
				t.Errorf("%s: Open created %s", filepath.Base(p), side)
			}
		}
	}
}

// Crash right after Create, before the checkpoint: the main file still says
// user_version 0, the schema is only in the WAL. It must still open.
func TestOpenAfterCrashBeforeCheckpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "live.vault")
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	f.Close()
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec1(t, db, "PRAGMA wal_autocheckpoint = 0")
	v, sk, err := vault.Create(pw1)
	if err != nil {
		t.Fatal(err)
	}
	if err := createSchema(db, v.Header(), strings.Repeat("ab", 16)); err != nil {
		t.Fatal(err)
	}
	// Snapshot main file + WAL while the connection is open (= crash state).
	crash := filepath.Join(dir, "crash.vault")
	for _, side := range []string{"", "-wal"} {
		b, err := os.ReadFile(path + side)
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(crash+side, b, 0o600)
	}
	hdr, _ := os.ReadFile(crash)
	if len(hdr) >= 64 && (hdr[60]|hdr[61]|hdr[62]|hdr[63]) != 0 {
		t.Fatal("test setup: user_version already in the main file")
	}
	s := mustOpen(t, crash, sk, pw1)
	if s.Vault().Header().VaultID != v.Header().VaultID {
		t.Fatal("wrong vault")
	}
}

// Damaged rows: listed as damaged, never edited, deleted or overwritten.
func TestDamagedRowsUntouched(t *testing.T) {
	s, path, _ := newStore(t)
	folder, _ := s.AddFolder("F", nil)
	good, _ := s.AddItem(vault.Item{Name: "good", FolderID: &folder})
	bad, _ := s.AddItem(vault.Item{Name: "bad", FolderID: &folder})
	before, _ := s.Get(bad)
	successor, err := s.Vault().UpdateItem(s.DeviceID(), before, vault.Item{Name: "newer"})
	if err != nil {
		t.Fatal(err)
	}

	db := rawDB(t, path)
	exec1(t, db, "UPDATE records SET modified_at = '2031-01-01T00:00:00Z' WHERE id = ?", bad)
	rowOf := func() string {
		var r string
		db.QueryRow("SELECT hex(blob) || vv || modified_at || deleted FROM records WHERE id = ?", bad).Scan(&r)
		return r
	}
	damaged := rowOf()

	recs, tampered, err := s.All()
	if err != nil || len(tampered) != 1 || tampered[0] != bad || len(recs) != 2 {
		t.Fatalf("All: %d records, damaged %v, %v", len(recs), tampered, err)
	}
	if err := s.UpdateItem(bad, "any", setTo(vault.Item{Name: "x"})); vault.CodeOf(err) != vault.CodeTampered {
		t.Errorf("edit damaged: %v", err)
	}
	if err := s.DeleteItem(bad, "any"); vault.CodeOf(err) != vault.CodeTampered {
		t.Errorf("delete damaged: %v", err)
	}
	if err := s.Put(successor); vault.CodeOf(err) != vault.CodeTampered {
		t.Errorf("overwrite damaged: %v", err)
	}
	counts, err := s.DeleteFolder(folder)
	if err != nil || counts.Items != 1 {
		t.Fatalf("delete folder: %+v %v", counts, err)
	}
	if rowOf() != damaged {
		t.Fatal("damaged row was changed")
	}
	if rec, _ := s.Get(good); rec.Kind != vault.RecordTombstone {
		t.Fatal("good item in the folder not deleted")
	}
}

// Optimistic concurrency: a change based on an old rev is refused when
// another process (here: a second handle on the same file, like the AutoFill
// extension) changed the record in between. Its edit stays intact.
func TestChangeWithOldRevRefused(t *testing.T) {
	s, path, sk := newStore(t)
	other := mustOpen(t, path, sk, pw1)
	folder := must(s.AddFolder("F", nil))
	target := must(s.AddFolder("G", nil))
	id := must(s.AddItem(vault.Item{Name: "v1", Fields: []vault.Field{{ID: "pw", Kind: vault.FieldPassword, Value: "OLD-SECRET"}}}))
	oldItemRev, oldFolderRev := revOf(t, s, id), revOf(t, s, folder)

	// The other process edits both after we read them.
	if err := other.UpdateItem(id, revOf(t, other, id), setTo(vault.Item{Name: "edited elsewhere",
		Fields: []vault.Field{{ID: "pw", Kind: vault.FieldPassword, Value: "NEW-SECRET"}}})); err != nil {
		t.Fatal(err)
	}
	if err := other.RenameFolder(folder, revOf(t, other, folder), "F2"); err != nil {
		t.Fatal(err)
	}

	keep := func(stored *vault.Item) (vault.Item, error) { // like "keep": true for the password
		return vault.Item{Name: "my edit", Fields: []vault.Field{stored.Fields[0]}}, nil
	}
	for name, err := range map[string]error{
		"update (keep)": s.UpdateItem(id, oldItemRev, keep),
		"update":        s.UpdateItem(id, oldItemRev, setTo(vault.Item{Name: "my edit"})),
		"delete":        s.DeleteItem(id, oldItemRev),
		"move item":     s.Move(id, oldItemRev, &target),
		"rename folder": s.RenameFolder(folder, oldFolderRev, "mine"),
		"move folder":   s.Move(folder, oldFolderRev, &target),
	} {
		if !errors.Is(err, vault.ErrRecordChanged) || vault.CodeOf(err) != vault.CodeConflict {
			t.Errorf("%s with old rev: %v", name, err)
		}
	}
	rec, _ := s.Get(id)
	f, _ := s.Get(folder)
	if rec.Item.Name != "edited elsewhere" || rec.Item.Fields[0].Value != "NEW-SECRET" || f.Folder.Name != "F2" || rec.Item.FolderID != nil {
		t.Fatalf("the other process's edit was overwritten: %+v / %+v", rec.Item, f.Folder)
	}
	// With the current rev, keep reads the CURRENT stored value.
	if err := s.UpdateItem(id, revOf(t, s, id), keep); err != nil {
		t.Fatal(err)
	}
	if rec, _ := s.Get(id); rec.Item.Fields[0].Value != "NEW-SECRET" || rec.Item.Name != "my edit" {
		t.Fatalf("kept value not from the current version: %+v", rec.Item)
	}
	if err := s.UpdateItem(strings.Repeat("e", 32), "x", keep); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("missing record: %v", err)
	}
}

// Read, check and write are ONE transaction: another process that tries to
// write between our read and our write waits for our commit and is then
// refused itself — neither edit is lost silently.
func TestChangeIsOneTransaction(t *testing.T) {
	s, path, sk := newStore(t)
	other := mustOpen(t, path, sk, pw1)
	id := must(s.AddItem(vault.Item{Name: "v1"}))
	rev := revOf(t, s, id)
	otherRev := revOf(t, other, id)

	otherErr := make(chan error, 1)
	testHook = func(step string) error {
		if step == "change-read" {
			testHook = nil
			go func() {
				otherErr <- other.UpdateItem(id, otherRev, setTo(vault.Item{Name: "other"}))
			}()
			time.Sleep(300 * time.Millisecond) // the other writer is now waiting for the lock
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if err := s.UpdateItem(id, rev, setTo(vault.Item{Name: "mine"})); err != nil {
		t.Fatal(err)
	}
	if err := <-otherErr; !errors.Is(err, vault.ErrRecordChanged) {
		t.Fatalf("the other write: %v", err)
	}
	if rec, _ := s.Get(id); rec.Item.Name != "mine" {
		t.Fatalf("stored %q", rec.Item.Name)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// The Secret Key Create holds is wiped when Create fails after deriving it.
func TestCreateWipesSecretKeyOnFailure(t *testing.T) {
	var held []byte
	testKeyHook = func(sk []byte) { held = sk }
	testHook = func(step string) error {
		if step == "schema" {
			return errors.New("injected")
		}
		return nil
	}
	t.Cleanup(func() { testKeyHook, testHook = nil, nil })
	s, sk, err := Create(filepath.Join(t.TempDir(), "v.vault"), pw1)
	if err == nil || s != nil || sk != nil {
		t.Fatal("Create succeeded")
	}
	if len(held) != 16 {
		t.Fatalf("hook saw %d bytes", len(held))
	}
	for _, b := range held {
		if b != 0 {
			t.Fatal("Secret Key not wiped after a failed Create")
		}
	}
}

// A header revision outside 1…MaxInt64 (only from a crafted backup) is an
// error, never a panic, and leaves no file behind.
func TestOutOfRangeHeaderRevision(t *testing.T) {
	for _, rev := range []uint64{0, math.MaxInt64 + 1, math.MaxUint64} {
		if _, err := revInt64(rev); vault.CodeOf(err) != vault.CodeTampered {
			t.Errorf("rev %d: %v", rev, err)
		}
	}
	v, _, err := vault.Create(pw1)
	if err != nil {
		t.Fatal(err)
	}
	h := v.Header()
	h.Rev = math.MaxUint64
	bad, err := vault.Open(h)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if _, err := CreateFromBackup(filepath.Join(dir, "r.vault"), bad, nil); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("CreateFromBackup: %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
}
