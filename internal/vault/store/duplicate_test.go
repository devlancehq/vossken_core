package store

import (
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func countRows(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM records").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestDuplicateItem(t *testing.T) {
	s, path, _ := newStore(t)
	fid, err := s.AddFolder("Work", nil)
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.AddItem(vault.Item{Name: "Bank", FolderID: &fid, Fields: []vault.Field{
		{Kind: vault.FieldUsername, Label: "User", Value: "sam"},
		{Kind: vault.FieldPassword, Label: "PW", Value: "PW-SECRET-9"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	db := rawDB(t, path)
	exec1(t, db, "UPDATE records SET dirty = 0") // so the copy's dirty flag is visible

	newID, skips, err := s.DuplicateItem(id, "Bank copy")
	if err != nil || skips != (vault.DuplicateSkips{}) {
		t.Fatalf("duplicate: %v %+v", err, skips)
	}
	cp, err := s.Get(newID)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Item.Name != "Bank copy" || cp.Item.FolderID == nil || *cp.Item.FolderID != fid || len(cp.Item.Fields) != 2 {
		t.Fatalf("copy: %+v", cp.Item)
	}
	if v, _ := cp.Item.Fields[1].Reveal("value"); v != "PW-SECRET-9" {
		t.Fatal("password not copied")
	}
	var dirty int
	db.QueryRow("SELECT dirty FROM records WHERE id = ?", newID).Scan(&dirty)
	if dirty != 1 {
		t.Fatal("copy not marked dirty")
	}
	db.QueryRow("SELECT dirty FROM records WHERE id = ?", id).Scan(&dirty)
	if dirty != 0 {
		t.Fatal("original was rewritten")
	}

	// Original's folder deleted (orphan): the copy goes to the top level,
	// where the tree shows the original too.
	frec, _ := s.Get(fid)
	tomb, err := s.Vault().DeleteRecord(s.DeviceID(), frec)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(tomb); err != nil {
		t.Fatal(err)
	}
	orphanCopy, _, err := s.DuplicateItem(id, "Bank copy 2")
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := s.Get(orphanCopy); c.Item.FolderID != nil {
		t.Fatal("orphan copy should be at the top level")
	}
}

func TestDuplicateItemRefused(t *testing.T) {
	s, path, _ := newStore(t)
	fid, _ := s.AddFolder("F", nil)
	live, _ := s.AddItem(vault.Item{Name: "live"})
	gone, _ := s.AddItem(vault.Item{Name: "gone"})
	if err := s.DeleteItem(gone, revOf(t, s, gone)); err != nil {
		t.Fatal(err)
	}
	damaged, _ := s.AddItem(vault.Item{Name: "damaged", Fields: []vault.Field{{Kind: vault.FieldPassword, Value: "PW-SECRET-D"}}})
	exec1(t, rawDB(t, path), `UPDATE records SET modified_at = '2030-01-01T00:00:00Z' WHERE id = ?`, damaged)

	before := countRows(t, s)
	for name, tc := range map[string]struct {
		id   string
		code vault.Code
	}{
		"folder":  {fid, vault.CodeInvalidArgument},
		"deleted": {gone, vault.CodeNotFound},
		"missing": {strings.Repeat("e", 32), vault.CodeNotFound},
		"damaged": {damaged, vault.CodeTampered},
	} {
		_, _, err := s.DuplicateItem(tc.id, "copy")
		if vault.CodeOf(err) != tc.code {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: error leaks a value: %q", name, err)
		}
	}
	if countRows(t, s) != before {
		t.Fatal("a refused duplicate wrote something")
	}
	s.Lock()
	if _, _, err := s.DuplicateItem(live, "copy"); vault.CodeOf(err) != vault.CodeLocked {
		t.Fatalf("locked: %v", err)
	}
}

// removeReadOnly goes through the same read-check-write as the update: a
// stale rev → CONFLICT, nothing removed; an editable ID → refused.
func TestUpdateItemRemovingChecksRev(t *testing.T) {
	s, _, _ := newStore(t)
	id, _ := s.AddItem(vault.Item{Name: "x", Fields: []vault.Field{{ID: "k1", Kind: vault.FieldText, Value: "a"}}})
	rev := revOf(t, s, id)
	keep := func(st *vault.Item) (vault.Item, error) { return vault.Item{Name: st.Name, Fields: st.Fields}, nil }
	if err := s.UpdateItemRemoving(id, rev, []string{"k1"}, keep); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("editable field in removeReadOnly: %v", err)
	}
	if err := s.UpdateItem(id, rev, keep); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateItemRemoving(id, rev, nil, keep); vault.CodeOf(err) != vault.CodeConflict {
		t.Fatalf("stale rev: %v", err)
	}
}
