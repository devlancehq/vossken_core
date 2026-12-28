package vault

import (
	"slices"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// Multi-select: move or delete several folders and items at once. The app sends
// only IDs and everything is checked again here. The store writes the result in
// one transaction.
//
// If a selection holds a folder and records inside it, Delete counts each record
// once and Move moves only the top-most ones (the rest follow their folder).

var (
	ErrSelectionEmpty     = &Error{Code: CodeInvalidArgument, Msg: "Nothing is selected"}
	ErrSelectionDuplicate = &Error{Code: CodeInvalidArgument, Msg: "An entry is selected more than once"}
	ErrSelectionDamaged   = &Error{Code: CodeTampered, Msg: "A selected entry is damaged and can't be changed"}
)

// SelectionCounts is what a multi-select delete removes. Folder names are
// included for the confirm dialog.
type SelectionCounts struct {
	Folders     int      // selected top-most folders
	FolderNames []string // their names, in tree order
	Subfolders  int      // folders inside the selected folders
	Items       int      // every item deleted, including those inside selected folders
	ItemsInside int      // the part of Items inside a selected folder
}

// MoveCounts is what a multi-select move moved (the top-most selected records).
type MoveCounts struct {
	Folders int
	Items   int
}

// checkSelection checks ids: not empty, well formed, no duplicates, not damaged,
// each a live record. Returns them as a set.
func (t *Tree) checkSelection(ids, damaged []string) (map[string]bool, error) {
	if len(ids) == 0 {
		return nil, ErrSelectionEmpty
	}
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		if crypto.ValidateID(id) != nil {
			return nil, NewError(CodeInvalidArgument, "Invalid entry ID", nil)
		}
		if set[id] {
			return nil, ErrSelectionDuplicate
		}
		set[id] = true
	}
	for _, id := range damaged {
		if set[id] {
			return nil, ErrSelectionDamaged
		}
	}
	for _, id := range ids {
		if t.records[id] == nil { // unknown or deleted
			return nil, ErrNotFound
		}
	}
	return set, nil
}

// container is the folder a live record is shown in ("" = top level).
func (t *Tree) container(id string) string {
	r := t.records[id]
	switch r.Kind {
	case RecordFolder:
		return t.parent[id]
	case RecordItem:
		if r.Item.FolderID != nil && t.isFolder(*r.Item.FolderID) {
			return *r.Item.FolderID
		}
	}
	return ""
}

// underAny reports whether folder f or one of its ancestors is in set.
func (t *Tree) underAny(f string, set map[string]bool) bool {
	for steps := 0; f != ""; f, steps = t.parent[f], steps+1 {
		if set[f] || steps > len(t.parent) {
			return true
		}
	}
	return false
}

// topMost returns the selected records not inside another selected folder, sorted by ID.
func (t *Tree) topMost(set map[string]bool) []string {
	folders := map[string]bool{}
	for id := range set {
		if t.records[id].Kind == RecordFolder {
			folders[id] = true
		}
	}
	var out []string
	for id := range set {
		if !t.underAny(t.container(id), folders) {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// DeleteSelection lists the records to tombstone (each selected record, plus
// everything inside selected folders, each once) with the counts. Damaged records
// can't be deleted.
func (t *Tree) DeleteSelection(ids, damaged []string) ([]string, SelectionCounts, error) {
	set, err := t.checkSelection(ids, damaged)
	if err != nil {
		return nil, SelectionCounts{}, err
	}
	var (
		c       SelectionCounts
		out     []string
		seen    = map[string]bool{}
		folders []string
	)
	add := func(id string) bool {
		if seen[id] {
			return false
		}
		seen[id] = true
		out = append(out, id)
		return true
	}
	for _, id := range t.topMost(set) {
		if t.records[id].Kind != RecordFolder {
			if add(id) {
				c.Items++
			}
			continue
		}
		folders = append(folders, id)
		plan, _, err := t.DeletePlan(id)
		if err != nil {
			return nil, SelectionCounts{}, err
		}
		for _, p := range plan {
			if !add(p) {
				continue
			}
			switch {
			case p == id:
				c.Folders++
			case t.records[p].Kind == RecordFolder:
				c.Subfolders++
			default:
				c.Items++
				c.ItemsInside++
			}
		}
	}
	slices.SortFunc(folders, t.byName)
	c.FolderNames = make([]string, 0, len(folders))
	for _, f := range folders {
		c.FolderNames = append(c.FolderNames, t.records[f].Folder.Name)
	}
	return out, c, nil
}

// MoveSelection checks a move into target (nil = top level) and returns the
// records to rewrite: the top-most selected records not already in target. It is
// refused if target isn't a folder, is selected or inside a selected folder, if a
// record can't be edited, or if a folder name clashes in target.
func (t *Tree) MoveSelection(ids, damaged []string, target *string) ([]string, MoveCounts, error) {
	set, err := t.checkSelection(ids, damaged)
	if err != nil {
		return nil, MoveCounts{}, err
	}
	tgt := ""
	if target != nil {
		if !t.isFolder(*target) {
			return nil, MoveCounts{}, ErrNotFound
		}
		tgt = *target
	}
	selFolders := map[string]bool{}
	for id := range set {
		if t.records[id].Kind == RecordFolder {
			selFolders[id] = true
		}
	}
	if t.underAny(tgt, selFolders) {
		return nil, MoveCounts{}, ErrMoveIntoItself
	}
	var (
		c     MoveCounts
		write []string
		names = map[string]bool{} // folded names of the folders moving in
	)
	for _, id := range t.topMost(set) {
		r := t.records[id]
		var stored *string
		switch r.Kind {
		case RecordFolder:
			c.Folders++
			stored = r.Folder.ParentID
		case RecordItem:
			c.Items++
			stored = r.Item.FolderID
		default:
			return nil, MoveCounts{}, ErrNeedsNewerVersion
		}
		if sameLocation(stored, target) {
			continue // already there
		}
		write = append(write, id)
		if r.Kind != RecordFolder {
			continue
		}
		if err := t.CheckFolderName(r.Folder.Name, target, id); err != nil {
			return nil, MoveCounts{}, err
		}
		k := foldKey(r.Folder.Name)
		if names[k] {
			return nil, MoveCounts{}, ErrFolderNameTaken
		}
		names[k] = true
	}
	return write, c, nil
}

func sameLocation(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// foldKey returns a key that is equal for two names exactly when sameFolderName says they match.
func foldKey(name string) string {
	rs := []rune(norm.NFC.String(name))
	for i, r := range rs {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		rs[i] = m
	}
	return string(rs)
}
