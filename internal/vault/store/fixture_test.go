package store

import (
	"database/sql"
	"encoding/json"
	"flag"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Format-1 fixture: a real vault file. Every later build must open it (migrating
// if needed) and read every record. Regenerate only to add a fixture for a new
// format, never to make a failing test pass:
//
//	go test -tags sqlite_omit_load_extension ./internal/vault/store -run TestFormatV1Fixture -update-fixtures

var updateFixtures = flag.Bool("update-fixtures", false, "regenerate testdata fixtures")

const (
	fixtureV1     = "testdata/format_v1.vossken-fixture"
	fixtureV1Info = "testdata/format_v1.json"
)

type fixtureInfo struct {
	Comment   string   `json:"_comment"`
	Password  string   `json:"password"`
	SecretKey string   `json:"secretKey"`
	Names     []string `json:"names"` // names of live items and folders
	Tombstone int      `json:"tombstones"`
}

func copyFixture(t *testing.T) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "fixture.vault")
	in, err := os.Open(fixtureV1)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	out.Close()
	return dst
}

func loadFixtureInfo(t *testing.T) (fixtureInfo, []byte) {
	t.Helper()
	raw, err := os.ReadFile(fixtureV1Info)
	if err != nil {
		t.Fatal(err)
	}
	var info fixtureInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.ParseSecretKey([]byte(info.SecretKey))
	if err != nil {
		t.Fatal(err)
	}
	return info, sk
}

func checkFixtureContent(t *testing.T, s *Store, info fixtureInfo) {
	t.Helper()
	recs, tampered, err := s.All()
	if err != nil || len(tampered) != 0 {
		t.Fatalf("All: tampered %v, %v", tampered, err)
	}
	var names []string
	tombs := 0
	for _, r := range recs {
		switch r.Kind {
		case vault.RecordItem:
			names = append(names, r.Item.Name)
		case vault.RecordFolder:
			names = append(names, r.Folder.Name)
		case vault.RecordTombstone:
			tombs++
		default:
			t.Fatalf("unexpected record kind %v", r.Kind)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, info.Names) || tombs != info.Tombstone {
		t.Fatalf("content: %q (%d tombstones), want %q (%d)", names, tombs, info.Names, info.Tombstone)
	}
}

func TestFormatV1Fixture(t *testing.T) {
	if *updateFixtures {
		writeFixtureV1(t)
	}
	info, sk := loadFixtureInfo(t)
	s := mustOpen(t, copyFixture(t), sk, []byte(info.Password))
	checkFixtureContent(t, s, info)
	if err := checkIntegrity(s.db); err != nil {
		t.Fatal(err)
	}
	// Offline, not signed out, no device seen yet.
	if st, err := s.SyncState(); err != nil || st.LoginNeeded || st.SignedOut || st.Mode != ModeOffline {
		t.Fatalf("sync state: %+v %v", st, err)
	}
	var seeded, known int
	if err := s.db.QueryRow(`SELECT devices_seeded, (SELECT count(*) FROM known_devices) FROM sync_state`).
		Scan(&seeded, &known); err != nil || seeded != 0 || known != 0 {
		t.Fatalf("device columns: %d %d %v", seeded, known, err)
	}
	// Still writable.
	if _, err := s.AddItem(vault.Item{Name: "added by a later build"}); err != nil {
		t.Fatal(err)
	}
}

// The fixture through a (test) migration: every record still verifies.
func TestFormatV1FixtureMigrated(t *testing.T) {
	info, sk := loadFixtureInfo(t)
	withMigrations(t, func(tx *sql.Tx) error {
		_, err := tx.Exec("CREATE TABLE added_in_v2 (x INTEGER)")
		return err
	})
	path := copyFixture(t)
	s := mustOpen(t, path, sk, []byte(info.Password))
	checkFixtureContent(t, s, info)
	if _, err := os.Stat(path + ".pre-v1"); !os.IsNotExist(err) {
		t.Fatal("pre-migration copy not removed after a good unlock")
	}
}

func writeFixtureV1(t *testing.T) {
	t.Helper()
	if latestFormat() != 1 {
		t.Fatal("the format-1 fixture is never rewritten: this build writes format", latestFormat())
	}
	dir := t.TempDir()
	password := "fixture password format 1"
	s, sk, err := Create(filepath.Join(dir, "v1.vault"), []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	must := func(id string, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	work := must(s.AddFolder("Work", nil))
	must(s.AddFolder("Private", nil))
	sub := must(s.AddFolder("Servers", &work))
	must(s.AddItem(vault.Item{Name: "GitLab", FolderID: &work, Fields: []vault.Field{
		{Kind: vault.FieldUsername, Label: "User", Value: "sam"},
		{Kind: vault.FieldPassword, Label: "Password", Value: "fixture-password-1"},
		{Kind: vault.FieldTOTP, Label: "2FA", TOTP: &vault.TOTPValue{Secret: "JBSWY3DPEHPK3PXP"}},
	}}))
	must(s.AddItem(vault.Item{Name: "Bank card", Fields: []vault.Field{
		{Kind: vault.FieldPassword, Label: "Card number", Value: "4111111111111111"},
	}}))
	must(s.AddItem(vault.Item{Name: "Server root", FolderID: &sub, Fields: []vault.Field{
		{Kind: vault.FieldNote, Label: "Note", Value: "line 1\nline 2"},
	}}))
	gone := must(s.AddItem(vault.Item{Name: "Deleted later"}))
	if err := s.DeleteItem(gone, revOf(t, s, gone)); err != nil {
		t.Fatal(err)
	}
	edited := must(s.AddItem(vault.Item{Name: "Edited v1"}))
	if err := s.UpdateItem(edited, revOf(t, s, edited), setTo(vault.Item{Name: "Edited v2"})); err != nil {
		t.Fatal(err)
	}

	// A clean single-file copy (no -wal / -shm).
	os.MkdirAll("testdata", 0o755)
	os.Remove(fixtureV1)
	if _, err := s.db.Exec("VACUUM INTO ?", fixtureV1); err != nil {
		t.Fatal(err)
	}
	display, _ := crypto.FormatSecretKey(sk)
	info := fixtureInfo{
		Comment: "SYNTHETIC TEST DATA — no real secrets: fixed public inputs / throwaway test vault. Generated by us (TestFormatV1Fixture -update-fixtures), file format 1, 2026-12-22. " +
			"Every later Vossken build must open format_v1.vossken-fixture and read every record.",
		Password: password, SecretKey: string(display),
		Names:     []string{"Bank card", "Edited v2", "GitLab", "Private", "Server root", "Servers", "Work"},
		Tombstone: 1,
	}
	out, _ := json.MarshalIndent(info, "", "  ")
	if err := os.WriteFile(fixtureV1Info, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s", fixtureV1)
}
