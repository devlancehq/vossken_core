package store

import (
	"errors"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// conflict lets two devices edit one item. b merges and gets the copy.
func conflict(t *testing.T) (a, b *Store, id string, c vault.Conflict) {
	t.Helper()
	a, b, _ = twoStores(t)
	field := func(v string) []vault.Field {
		return []vault.Field{{ID: "pw", Kind: vault.FieldPassword, Label: "PW", Value: v}}
	}
	id, _ = a.AddItem(vault.Item{Name: "base", Fields: field("0")})
	apply(t, b, -1, sealedOf(t, a, id))
	if err := b.UpdateItem(id, revOf(t, b, id), setTo(vault.Item{Name: "from b", Fields: field("b")})); err != nil {
		t.Fatal(err)
	}
	if err := a.UpdateItem(id, revOf(t, a, id), setTo(vault.Item{Name: "from a", Fields: field("a")})); err != nil {
		t.Fatal(err)
	}
	keptAt, otherAt := sealedOf(t, a, id).Meta.ModifiedAt, sealedOf(t, b, id).Meta.ModifiedAt
	apply(t, b, -1, sealedOf(t, a, id))
	cs := conflicts(t, b)
	if len(cs) != 1 || cs[0].Item.Meta.ID != id {
		t.Fatalf("conflicts: %+v", cs)
	}
	c = cs[0]
	want := vault.ConflictInfo{Kept: vault.ConflictVersion{Device: a.DeviceID(), At: keptAt},
		Other: vault.ConflictVersion{Device: b.DeviceID(), At: otherAt}}
	if c.Copy.Item.Conflict == nil || *c.Copy.Item.Conflict != want {
		t.Fatalf("origin: %+v, want %+v", c.Copy.Item.Conflict, want)
	}
	return a, b, id, c
}

func conflicts(t *testing.T, s *Store) []vault.Conflict {
	t.Helper()
	tree, _, err := s.Tree()
	if err != nil {
		t.Fatal(err)
	}
	return tree.Conflicts()
}

func TestResolveConflict(t *testing.T) {
	for keep, want := range map[Keep]struct{ item, value, copy string }{
		KeepCurrent: {"from a", "a", "<deleted>"},
		KeepOther:   {"from b", "b", "<deleted>"},
		KeepBoth:    {"from a", "a", "from b (conflict copy)"},
	} {
		t.Run(string(keep), func(t *testing.T) {
			a, b, id, c := conflict(t)
			cp := c.Copy.Meta.ID
			apply(t, a, -1, sealedOf(t, b, id), sealedOf(t, b, cp)) // the other device knows the conflict too
			if err := b.ResolveConflict(cp, vault.Rev(c.Copy), vault.Rev(c.Item), keep); err != nil {
				t.Fatal(err)
			}
			res := apply(t, a, -1, sealedOf(t, b, id), sealedOf(t, b, cp))
			if res.ConflictCopies != 0 {
				t.Fatalf("resolving made a new conflict: %+v", res)
			}
			for _, s := range []*Store{a, b} {
				rec, err := s.Get(id)
				if err != nil {
					t.Fatal(err)
				}
				if rec.Item.Name != want.item || rec.Item.Fields[0].Value != want.value || rec.Item.ConflictOf != "" ||
					rec.Item.Conflict != nil || rec.Item.CreatedAt != c.Item.Item.CreatedAt {
					t.Fatalf("item: %+v", rec.Item)
				}
				if got := itemName(t, s, cp); got != want.copy {
					t.Fatalf("copy: %q", got)
				}
				if len(conflicts(t, s)) != 0 {
					t.Fatal("still listed")
				}
			}
		})
	}
}

// KeepOther follows the copy's folder, unless that folder is gone.
func TestResolveConflictFolder(t *testing.T) {
	for _, gone := range []bool{false, true} {
		_, b, id, c := conflict(t)
		cp := c.Copy.Meta.ID
		folder := must(b.AddFolder("New", nil))
		if err := b.Move(cp, vault.Rev(c.Copy), &folder); err != nil {
			t.Fatal(err)
		}
		if gone { // only the folder's own record, so the copy is an orphan
			rec, _ := b.Get(folder)
			del, err := b.v.DeleteRecord(b.DeviceID(), rec)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.Put(del); err != nil {
				t.Fatal(err)
			}
		}
		if err := b.ResolveConflict(cp, revOf(t, b, cp), vault.Rev(c.Item), KeepOther); err != nil {
			t.Fatal(err)
		}
		rec, _ := b.Get(id)
		if got := rec.Item.FolderID; gone != (got == nil) || (got != nil && *got != folder) {
			t.Fatalf("gone %v: folder %v", gone, got)
		}
	}
}

func TestResolveConflictRefused(t *testing.T) {
	_, b, id, c := conflict(t)
	cp, cr, ir := c.Copy.Meta.ID, vault.Rev(c.Copy), vault.Rev(c.Item)
	before := rowState(t, b.db)
	for name, tc := range map[string]struct {
		id, copyRev, itemRev string
		keep                 Keep
		want                 error
	}{
		"old copy":       {cp, "x", ir, KeepBoth, vault.ErrRecordChanged},
		"old item":       {cp, cr, "x", KeepCurrent, vault.ErrRecordChanged},
		"not a copy":     {id, ir, ir, KeepCurrent, vault.ErrNoConflict},
		"missing":        {"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", cr, ir, KeepCurrent, vault.ErrNoConflict},
		"unknown choice": {cp, cr, ir, "none", nil},
	} {
		err := b.ResolveConflict(tc.id, tc.copyRev, tc.itemRev, tc.keep)
		if err == nil || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !sameState(before, rowState(t, b.db)) {
		t.Fatal("a refused call wrote something")
	}

	// Without its item, a copy is a normal item.
	if err := b.DeleteItem(id, ir); err != nil {
		t.Fatal(err)
	}
	if len(conflicts(t, b)) != 0 {
		t.Fatal("listed without its item")
	}
	if err := b.ResolveConflict(cp, cr, ir, KeepCurrent); !errors.Is(err, vault.ErrNoConflict) {
		t.Fatal(err)
	}
	b.Lock()
	if err := b.ResolveConflict(cp, cr, ir, KeepBoth); !errors.Is(err, vault.ErrLocked) {
		t.Fatal(err)
	}
}

// Either both writes happen or none.
func TestResolveConflictIsAtomic(t *testing.T) {
	_, b, _, c := conflict(t)
	before := rowState(t, b.db)
	n := 0
	testHook = func(point string) error {
		if point == "resolve" {
			if n++; n == 2 {
				return errors.New("stop")
			}
		}
		return nil
	}
	t.Cleanup(func() { testHook = nil })
	if err := b.ResolveConflict(c.Copy.Meta.ID, vault.Rev(c.Copy), vault.Rev(c.Item), KeepOther); err == nil || n != 2 {
		t.Fatalf("%v after %d writes", err, n)
	}
	if !sameState(before, rowState(t, b.db)) {
		t.Fatal("half a change was written")
	}
}
