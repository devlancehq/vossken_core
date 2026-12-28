package store

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// rowState is every row's (id, vv, deleted, dirty, modified_by) — to prove
// that a failed multi-select call wrote nothing.
func rowState(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.Query("SELECT id, vv || '/' || deleted || '/' || dirty || '/' || modified_by || '/' || hex(blob) FROM records")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, st string
		if err := rows.Scan(&id, &st); err != nil {
			t.Fatal(err)
		}
		out[id] = st
	}
	return out
}

func sameState(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// Tree:
//
//	Root ─ Sub ─ i1
//	     └ i0
//	Other ─ i2
//	top
type selFixture struct {
	s                *Store
	path             string
	sk               []byte
	root, sub, other string
	i0, i1, i2, top  string
}

func newSelFixture(t *testing.T) selFixture {
	s, path, sk := newStore(t)
	f := selFixture{s: s, path: path, sk: sk}
	f.root = must(s.AddFolder("Root", nil))
	f.sub = must(s.AddFolder("Sub", &f.root))
	f.other = must(s.AddFolder("Other", nil))
	f.i0 = must(s.AddItem(vault.Item{Name: "i0", FolderID: &f.root}))
	f.i1 = must(s.AddItem(vault.Item{Name: "i1", FolderID: &f.sub,
		Fields: []vault.Field{{ID: "pw", Kind: vault.FieldPassword, Value: "HIDDEN-VALUE-1"}}}))
	f.i2 = must(s.AddItem(vault.Item{Name: "i2", FolderID: &f.other}))
	f.top = must(s.AddItem(vault.Item{Name: "top"}))
	// Everything clean, so the dirty flags below come from the multi-select call.
	exec1(t, rawDB(t, path), "UPDATE records SET dirty = 0")
	return f
}

func TestMoveRecords(t *testing.T) {
	f := newSelFixture(t)
	db := rawDB(t, f.path)
	before := rowState(t, db)
	// Sub and i1 (inside Sub) and top → Other: only Sub and top are rewritten.
	c, err := f.s.MoveRecords([]string{f.i1, f.sub, f.top}, &f.other)
	if err != nil || c.Folders != 1 || c.Items != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	after := rowState(t, db)
	for _, id := range []string{f.sub, f.top} {
		if after[id] == before[id] {
			t.Errorf("%s not rewritten", id)
		}
		var dirty, deleted int
		var vv string
		db.QueryRow("SELECT dirty, deleted, vv FROM records WHERE id = ?", id).Scan(&dirty, &deleted, &vv)
		if dirty != 1 || deleted != 0 || vv != `{"`+f.s.DeviceID()+`":2}` {
			t.Errorf("%s: dirty %d deleted %d vv %s", id, dirty, deleted, vv)
		}
	}
	for _, id := range []string{f.root, f.other, f.i0, f.i1, f.i2} {
		if after[id] != before[id] {
			t.Errorf("%s changed but wasn't moved", id)
		}
	}
	sub, _ := f.s.Get(f.sub)
	top, _ := f.s.Get(f.top)
	i1, _ := f.s.Get(f.i1)
	if *sub.Folder.ParentID != f.other || *top.Item.FolderID != f.other || *i1.Item.FolderID != f.sub ||
		sub.Folder.Name != "Sub" || top.Item.Name != "top" {
		t.Fatal("wrong locations after move")
	}
	// The hidden value went along untouched.
	if i1.Item.Fields[0].Value != "HIDDEN-VALUE-1" {
		t.Fatal("hidden value changed")
	}
	// To the top level.
	if c, err := f.s.MoveRecords([]string{f.sub}, nil); err != nil || c.Folders != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if sub, _ := f.s.Get(f.sub); sub.Folder.ParentID != nil {
		t.Fatal("not at top level")
	}
}

func TestMoveRecordsRefusedWritesNothing(t *testing.T) {
	f := newSelFixture(t)
	db := rawDB(t, f.path)
	before := rowState(t, db)
	missing := "0123456789abcdef0123456789abcdef"
	for name, call := range map[string]func() error{
		"into itself":  func() error { _, err := f.s.MoveRecords([]string{f.top, f.root}, &f.sub); return err },
		"unknown id":   func() error { _, err := f.s.MoveRecords([]string{f.top, missing}, &f.other); return err },
		"duplicate id": func() error { _, err := f.s.MoveRecords([]string{f.top, f.top}, &f.other); return err },
		"empty":        func() error { _, err := f.s.MoveRecords(nil, &f.other); return err },
		"target item":  func() error { _, err := f.s.MoveRecords([]string{f.top}, &f.i2); return err },
		"target gone":  func() error { _, err := f.s.MoveRecords([]string{f.top}, &missing); return err },
	} {
		if err := call(); err == nil {
			t.Errorf("%s: no error", name)
		}
		if !sameState(before, rowState(t, db)) {
			t.Fatalf("%s: something was written", name)
		}
	}
}

func TestMoveRecordsNameTaken(t *testing.T) {
	f := newSelFixture(t)
	must(f.s.AddFolder("SUB", nil))
	db := rawDB(t, f.path)
	before := rowState(t, db)
	if _, err := f.s.MoveRecords([]string{f.top, f.sub}, nil); !errors.Is(err, vault.ErrFolderNameTaken) {
		t.Fatal(err)
	}
	if !sameState(before, rowState(t, db)) {
		t.Fatal("something was written")
	}
}

func TestDeleteRecords(t *testing.T) {
	f := newSelFixture(t)
	ids := []string{f.i1, f.root, f.top} // i1 is inside Root/Sub: counted once
	p, err := f.s.DeletePreview(ids)
	if err != nil || p.Folders != 1 || len(p.FolderNames) != 1 || p.FolderNames[0] != "Root" || p.Subfolders != 1 ||
		p.Items != 3 || p.ItemsInside != 2 {
		t.Fatalf("preview %+v %v", p, err)
	}
	db := rawDB(t, f.path)
	before := rowState(t, db)
	if _, err := f.s.DeletePreview(ids); err != nil || !sameState(before, rowState(t, db)) {
		t.Fatal("preview wrote something")
	}
	c, err := f.s.DeleteRecords(ids)
	if err != nil || c.Folders != p.Folders || c.Items != p.Items || c.Subfolders != p.Subfolders || c.ItemsInside != p.ItemsInside {
		t.Fatalf("delete %+v %v", c, err)
	}
	for _, id := range []string{f.root, f.sub, f.i0, f.i1, f.top} {
		rec, err := f.s.Get(id)
		if err != nil || rec.Kind != vault.RecordTombstone {
			t.Fatalf("%s not a tombstone: %v", id, err)
		}
		var dirty int
		var vv string
		db.QueryRow("SELECT dirty, vv FROM records WHERE id = ?", id).Scan(&dirty, &vv)
		if dirty != 1 || vv != `{"`+f.s.DeviceID()+`":2}` {
			t.Errorf("%s: dirty %d vv %s", id, dirty, vv)
		}
	}
	for _, id := range []string{f.other, f.i2} {
		if rec, _ := f.s.Get(id); rec.Kind == vault.RecordTombstone {
			t.Fatalf("%s deleted but not selected", id)
		}
	}
	// Deleted records can't be selected again.
	if _, err := f.s.DeleteRecords([]string{f.top}); !errors.Is(err, vault.ErrNotFound) {
		t.Fatal(err)
	}
}

// Fail half-way through the write → nothing changed (one transaction).
func TestSelectionRollbackHalfway(t *testing.T) {
	for _, op := range []string{"move", "delete"} {
		t.Run(op, func(t *testing.T) {
			f := newSelFixture(t)
			db := rawDB(t, f.path)
			before := rowState(t, db)
			n := 0
			testHook = func(step string) error {
				if step == "put" {
					if n++; n == 2 {
						return errors.New("injected")
					}
				}
				return nil
			}
			t.Cleanup(func() { testHook = nil })
			var err error
			if op == "move" {
				_, err = f.s.MoveRecords([]string{f.sub, f.top, f.i0}, &f.other)
			} else {
				_, err = f.s.DeleteRecords([]string{f.root, f.top})
			}
			testHook = nil
			if err == nil || n < 2 {
				t.Fatalf("no failure (%d puts): %v", n, err)
			}
			if !sameState(before, rowState(t, db)) {
				t.Fatal("partial write")
			}
		})
	}
}

// Another process changes a selected record after the plan was made → the
// whole call is refused (CONFLICT), its edit stays, nothing else is written.
func TestSelectionConflictWithOtherProcess(t *testing.T) {
	for _, op := range []string{"move", "delete"} {
		t.Run(op, func(t *testing.T) {
			f := newSelFixture(t)
			other := mustOpen(t, f.path, f.sk, pw1)
			testHook = func(step string) error {
				if step == "selection-planned" {
					testHook = nil
					if err := other.UpdateItem(f.top, revOf(t, other, f.top), setTo(vault.Item{Name: "edited elsewhere"})); err != nil {
						t.Error(err)
					}
				}
				return nil
			}
			t.Cleanup(func() { testHook = nil })
			db := rawDB(t, f.path)
			var err error
			if op == "move" {
				_, err = f.s.MoveRecords([]string{f.i0, f.top}, &f.other)
			} else {
				_, err = f.s.DeleteRecords([]string{f.i0, f.top})
			}
			if vault.CodeOf(err) != vault.CodeConflict {
				t.Fatalf("got %v", err)
			}
			if rec, _ := f.s.Get(f.top); rec.Kind != vault.RecordItem || rec.Item.Name != "edited elsewhere" || rec.Item.FolderID != nil {
				t.Fatal("the other process's edit was overwritten")
			}
			if rec, _ := f.s.Get(f.i0); rec.Kind != vault.RecordItem || *rec.Item.FolderID != f.root {
				t.Fatal("i0 was changed")
			}
			var dirty int
			db.QueryRow("SELECT count(*) FROM records WHERE dirty = 1 AND id != ?", f.top).Scan(&dirty)
			if dirty != 0 {
				t.Fatal("something else was written")
			}
		})
	}
}

// A damaged row can't be moved or deleted; selecting one refuses the whole
// call and its bytes stay as they are.
func TestSelectionDamagedRow(t *testing.T) {
	f := newSelFixture(t)
	db := rawDB(t, f.path)
	exec1(t, db, "UPDATE records SET modified_at = '2031-01-01T00:00:00Z' WHERE id = ?", f.i2)
	before := rowState(t, db)
	if _, err := f.s.MoveRecords([]string{f.top, f.i2}, &f.root); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("move: %v", err)
	}
	if _, err := f.s.DeleteRecords([]string{f.top, f.i2}); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("delete: %v", err)
	}
	if _, err := f.s.DeletePreview([]string{f.i2}); vault.CodeOf(err) != vault.CodeTampered {
		t.Fatalf("preview: %v", err)
	}
	if !sameState(before, rowState(t, db)) {
		t.Fatal("something was written")
	}
	// Deleting its folder still leaves the damaged row alone (as DeleteFolder).
	if _, err := f.s.DeleteRecords([]string{f.other}); err != nil {
		t.Fatal(err)
	}
	if rowState(t, db)[f.i2] != before[f.i2] {
		t.Fatal("damaged row changed")
	}
}

func TestSelectionLocked(t *testing.T) {
	f := newSelFixture(t)
	f.s.Lock()
	if _, err := f.s.MoveRecords([]string{f.top}, &f.root); !errors.Is(err, vault.ErrLocked) {
		t.Fatal(err)
	}
	if _, err := f.s.DeleteRecords([]string{f.top}); !errors.Is(err, vault.ErrLocked) {
		t.Fatal(err)
	}
	if _, err := f.s.DeletePreview([]string{f.top}); !errors.Is(err, vault.ErrLocked) {
		t.Fatal(err)
	}
}
