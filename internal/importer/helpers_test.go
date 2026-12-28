package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

const testDate = "2026-12-12"

var testPassword = []byte("correct horse battery")

type testVault struct {
	s  *store.Store
	sk []byte
}

func newVault(t *testing.T) *testVault {
	t.Helper()
	s, sk, err := store.Create(filepath.Join(t.TempDir(), "vault.db"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close(); crypto.Wipe(sk) })
	return &testVault{s: s, sk: sk}
}

func (tv *testVault) unlockAgain(t *testing.T) {
	t.Helper()
	if !tv.s.Vault().IsLocked() {
		return
	}
	if err := tv.s.Unlock(testPassword, tv.sk); err != nil {
		t.Fatal(err)
	}
}

// fixturePath copies a testdata file into a temp dir (tests change some copies).
func fixturePath(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return writeTemp(t, name, b)
}

func writeTemp(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func req(path string, f Format, pw string) Request {
	return Request{Source: PathSource(path), Format: f, Options: Options{Date: testDate}, Password: []byte(pw)}
}

func mustPreview(t *testing.T, s *store.Store, r Request) Preview {
	t.Helper()
	pv, err := RunPreview(s, r)
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	return pv
}

func mustImport(t *testing.T, s *store.Store, r Request) (Preview, Result) {
	t.Helper()
	pv := mustPreview(t, s, r)
	res, err := RunCommit(s, r, pv.FileSHA256)
	if err != nil {
		t.Fatalf("commit: %v", err)
	}
	return pv, res
}

// items returns the items directly in folder id, by name.
func items(t *testing.T, s *store.Store, folderID string) map[string]*vault.Item {
	t.Helper()
	tree, _, err := s.Tree()
	if err != nil {
		t.Fatal(err)
	}
	rows, err := tree.ListItems(&folderID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*vault.Item{}
	for _, r := range rows {
		rec := tree.Record(r.ID)
		if _, dup := out[r.Name]; dup {
			out[r.Name+"#2"] = rec.Item
			continue
		}
		out[r.Name] = rec.Item
	}
	return out
}

func subFolders(t *testing.T, s *store.Store, parent string) map[string]string {
	t.Helper()
	tree, _, err := s.Tree()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range tree.ListTree() {
		if f.ParentID != nil && *f.ParentID == parent {
			out[f.Name] = f.ID
		}
	}
	return out
}

func recordCount(t *testing.T, s *store.Store) int {
	t.Helper()
	recs, _, err := s.All()
	if err != nil {
		t.Fatal(err)
	}
	return len(recs)
}

type fieldView struct{ kind, label, value string }

func fieldList(it *vault.Item) []fieldView {
	var out []fieldView
	for _, f := range it.Fields {
		v := f.Value
		if f.IsStructured() {
			v = f.Summary()
		}
		out = append(out, fieldView{f.Kind, f.Label, v})
	}
	return out
}

func wantCode(t *testing.T, err error, code vault.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got nil", code)
	}
	if got := vault.CodeOf(err); got != code {
		t.Fatalf("want %s, got %s (%v)", code, got, err)
	}
}

func wantErr(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("want %v, got %v", want, err)
	}
}

func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Clone(b)
}

func readTestdata(name string) ([]byte, error) { return os.ReadFile(filepath.Join("testdata", name)) }
