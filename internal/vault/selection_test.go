package vault

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// sampleTree (folders_test.go):
//
//	Work(1) ─ Dev(2) ─ Go(3): Proxy(11), Grafana(12)
//	        │         └ GitLab(10)
//	        ├ Ops(4): Pager(13)
//	        └ Slack(16)
//	Home(5): Wifi(14)
//	Bank(15)
func selectionTree(extra ...*Record) *Tree {
	return NewTree(append(sampleTree(), extra...))
}

func TestDeleteSelection(t *testing.T) {
	unsupported := &Record{Meta: RecordMeta{ID: rid(40)}, Kind: RecordUnsupported}
	tests := []struct {
		name    string
		ids     []string
		damaged []string
		want    SelectionCounts
		records int // tombstones to write
		err     error
	}{
		{name: "one item", ids: []string{rid(15)}, want: SelectionCounts{Items: 1, FolderNames: []string{}}, records: 1},
		{name: "folder with everything inside", ids: []string{rid(1)},
			want: SelectionCounts{Folders: 1, FolderNames: []string{"Work"}, Subfolders: 3, Items: 5, ItemsInside: 5}, records: 9},
		{name: "folder + an item inside it counts the item once", ids: []string{rid(11), rid(2)},
			want: SelectionCounts{Folders: 1, FolderNames: []string{"Dev"}, Subfolders: 1, Items: 3, ItemsInside: 3}, records: 5},
		{name: "folder + a sub-folder inside it", ids: []string{rid(3), rid(1)},
			want: SelectionCounts{Folders: 1, FolderNames: []string{"Work"}, Subfolders: 3, Items: 5, ItemsInside: 5}, records: 9},
		{name: "mixed folders and items, names sorted", ids: []string{rid(5), rid(15), rid(4)},
			want: SelectionCounts{Folders: 2, FolderNames: []string{"Home", "Ops"}, Items: 3, ItemsInside: 2}, records: 5},
		{name: "unsupported record may be deleted", ids: []string{rid(40)},
			want: SelectionCounts{Items: 1, FolderNames: []string{}}, records: 1},
		{name: "empty", ids: []string{}, err: ErrSelectionEmpty},
		{name: "nil", ids: nil, err: ErrSelectionEmpty},
		{name: "unknown", ids: []string{rid(15), rid(99)}, err: ErrNotFound},
		{name: "duplicate", ids: []string{rid(15), rid(15)}, err: ErrSelectionDuplicate},
		{name: "damaged", ids: []string{rid(15), rid(77)}, damaged: []string{rid(77)}, err: ErrSelectionDamaged},
		{name: "deleted (tombstone)", ids: []string{rid(60)}, err: ErrNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := selectionTree(unsupported, tombRec(rid(60)))
			ids, c, err := tr.DeleteSelection(tc.ids, tc.damaged)
			if tc.err != nil {
				if !errors.Is(err, tc.err) || ids != nil {
					t.Fatalf("got %v (%d ids), want %v", err, len(ids), tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.FolderNames, tc.want.FolderNames) || c.Folders != tc.want.Folders ||
				c.Subfolders != tc.want.Subfolders || c.Items != tc.want.Items || c.ItemsInside != tc.want.ItemsInside {
				t.Fatalf("counts %+v, want %+v", c, tc.want)
			}
			if len(ids) != tc.records {
				t.Fatalf("%d records, want %d", len(ids), tc.records)
			}
			seen := map[string]bool{}
			for _, id := range ids {
				if seen[id] {
					t.Fatalf("%s listed twice", id)
				}
				seen[id] = true
			}
		})
	}
}

func TestSelectionRejectsMalformedIDs(t *testing.T) {
	tr := selectionTree()
	for _, id := range []string{"", "x", strings.ToUpper(rid(15)), rid(15) + "|", rid(15)[:31]} {
		if _, _, err := tr.DeleteSelection([]string{id}, nil); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("delete %q: %v", id, err)
		}
		if _, _, err := tr.MoveSelection([]string{id}, nil, nil); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("move %q: %v", id, err)
		}
	}
}

func TestMoveSelection(t *testing.T) {
	unsupported := &Record{Meta: RecordMeta{ID: rid(40)}, Kind: RecordUnsupported}
	tests := []struct {
		name   string
		ids    []string
		target string // "" = top level
		want   MoveCounts
		write  []string
		err    error
	}{
		{name: "items into a folder", ids: []string{rid(15), rid(14)}, target: rid(4),
			want: MoveCounts{Items: 2}, write: []string{rid(14), rid(15)}},
		{name: "folder + item to top level", ids: []string{rid(2), rid(13)},
			want: MoveCounts{Folders: 1, Items: 1}, write: []string{rid(2), rid(13)}},
		{name: "children follow their parent", ids: []string{rid(2), rid(3), rid(10), rid(11)}, target: rid(4),
			want: MoveCounts{Folders: 1}, write: []string{rid(2)}},
		{name: "already in the target is not rewritten", ids: []string{rid(16), rid(15)}, target: rid(1),
			want: MoveCounts{Items: 2}, write: []string{rid(15)}},
		{name: "everything already there", ids: []string{rid(16), rid(4)}, target: rid(1),
			want: MoveCounts{Folders: 1, Items: 1}, write: nil},
		{name: "into a selected folder", ids: []string{rid(2), rid(15)}, target: rid(2), err: ErrMoveIntoItself},
		{name: "into a descendant of a selected folder", ids: []string{rid(1)}, target: rid(3), err: ErrMoveIntoItself},
		{name: "into a descendant of a nested selected folder", ids: []string{rid(1), rid(2)}, target: rid(3), err: ErrMoveIntoItself},
		{name: "target missing", ids: []string{rid(15)}, target: rid(99), err: ErrNotFound},
		{name: "target is an item", ids: []string{rid(14)}, target: rid(15), err: ErrNotFound},
		{name: "target deleted", ids: []string{rid(15)}, target: rid(60), err: ErrNotFound},
		{name: "unknown id", ids: []string{rid(15), rid(98)}, target: rid(5), err: ErrNotFound},
		{name: "duplicate id", ids: []string{rid(15), rid(15)}, target: rid(5), err: ErrSelectionDuplicate},
		{name: "empty", ids: []string{}, target: rid(5), err: ErrSelectionEmpty},
		{name: "unsupported can't be moved", ids: []string{rid(15), rid(40)}, target: rid(5), err: ErrNeedsNewerVersion},
		{name: "name taken in the target", ids: []string{rid(41)}, target: rid(1), err: ErrFolderNameTaken},
		{name: "two moved folders share a name (case + NFC)", ids: []string{rid(42), rid(43)}, err: ErrFolderNameTaken},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := selectionTree(unsupported, tombRec(rid(60)),
				folderRec(rid(41), "dev", rid(5)),   // "Dev" exists in Work
				folderRec(rid(42), "Café", rid(5)),  // composed é
				folderRec(rid(43), "CAFÉ", rid(4))) // decomposed É
			write, c, err := tr.MoveSelection(tc.ids, nil, ptr(tc.target))
			if tc.err != nil {
				if !errors.Is(err, tc.err) || write != nil {
					t.Fatalf("got %v (%v), want %v", err, write, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if c != tc.want || !slices.Equal(write, tc.write) {
				t.Fatalf("counts %+v write %v, want %+v %v", c, write, tc.want, tc.write)
			}
		})
	}
}

// An orphan item (its folder is gone) is shown at the top level; moving it
// to the top level writes it, so the dangling folder link is cleared.
func TestMoveSelectionClearsOrphanLink(t *testing.T) {
	tr := selectionTree(itemRec(rid(50), "Orphan", rid(77)))
	write, c, err := tr.MoveSelection([]string{rid(50)}, nil, nil)
	if err != nil || c.Items != 1 || !slices.Equal(write, []string{rid(50)}) {
		t.Fatalf("%v %+v %v", write, c, err)
	}
}

func TestMoveSelectionDamagedRefused(t *testing.T) {
	tr := selectionTree()
	if _, _, err := tr.MoveSelection([]string{rid(15), rid(70)}, []string{rid(70)}, nil); !errors.Is(err, ErrSelectionDamaged) ||
		CodeOf(err) != CodeTampered {
		t.Fatal(err)
	}
}

// A loop of folders (possible after concurrent moves on two devices) is
// broken in the tree; selection walks must still terminate.
func TestSelectionWithFolderLoop(t *testing.T) {
	tr := NewTree([]*Record{
		folderRec(rid(1), "A", rid(2)),
		folderRec(rid(2), "B", rid(1)),
		itemRec(rid(3), "x", rid(2)),
	})
	// The loop is broken at the smallest ID: A is top level, B inside A.
	if _, c, err := tr.DeleteSelection([]string{rid(1), rid(2), rid(3)}, nil); err != nil ||
		c.Folders != 1 || c.Subfolders != 1 || c.Items != 1 || c.ItemsInside != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, _, err := tr.MoveSelection([]string{rid(1)}, nil, ptr(rid(2))); !errors.Is(err, ErrMoveIntoItself) {
		t.Fatal(err)
	}
	if w, c, err := tr.MoveSelection([]string{rid(2)}, nil, nil); err != nil || c.Folders != 1 || len(w) != 1 {
		t.Fatalf("%v %+v %v", w, c, err)
	}
}

func TestFoldKeyMatchesSameFolderName(t *testing.T) {
	pairs := [][2]string{{"Work", "WORK"}, {"Café", "CAFÉ"}, {"Straße", "STRASSE"}, {"Kelvin", "Kelvin"}, {"a", "b"}}
	for _, p := range pairs {
		if (foldKey(p[0]) == foldKey(p[1])) != sameFolderName(p[0], p[1]) {
			t.Errorf("%q vs %q: foldKey and sameFolderName disagree", p[0], p[1])
		}
	}
}

// End to end with real sealed records: every planned record becomes a
// tombstone with its version bumped by the deleting device.
func TestDeleteSelectionSealsTombstones(t *testing.T) {
	v, _ := mustCreate(t)
	seal := func(sr SealedRecord, err error) SealedRecord {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return sr
	}
	f := seal(v.NewFolder(dev1, Folder{Name: "F"}))
	a := seal(v.NewItem(dev1, Item{Name: "a", FolderID: &f.Meta.ID}))
	b := seal(v.NewItem(dev1, Item{Name: "b"}))
	var recs []*Record
	for _, sr := range []SealedRecord{f, a, b} {
		recs = append(recs, mustOpen(t, v, sr))
	}
	tr := NewTree(recs)
	ids, _, err := tr.DeleteSelection([]string{f.Meta.ID, b.Meta.ID}, nil)
	if err != nil || len(ids) != 3 {
		t.Fatal(ids, err)
	}
	for _, id := range ids {
		sr, err := v.DeleteRecord(dev2, tr.Record(id))
		if err != nil {
			t.Fatal(err)
		}
		got := mustOpen(t, v, sr)
		if got.Kind != RecordTombstone || !sr.Meta.Deleted || sr.Meta.VersionVector.Counter(dev2) != 1 || sr.Meta.VersionVector.Counter(dev1) != 1 {
			t.Fatalf("tombstone %s: %+v", id, sr.Meta)
		}
	}
}
