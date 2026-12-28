package vault

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

// Folders nest to any depth; an item is in one folder (null = top level).
// Orphans (parent missing, deleted or in a loop) show at the top level. Every
// walk is iterative with a visited set, so a loop or a very deep tree can't hang
// or overflow the stack.

// Tree indexes the vault's records for folder views, counts and folder checks.
// It points at decrypted records, so drop it on lock.
type Tree struct {
	records map[string]*Record
	parent  map[string]string   // folder ID → effective parent ("" = top level)
	depth   map[string]int      // folder ID → depth (top level = 0)
	sortKey map[string]string   // ID → name without case
	child   map[string][]string // effective parent ("" = top) → child folder IDs
	items   map[string][]string // effective folder ("" = top) → item IDs
}

// NewTree indexes records. Tombstones and device records are left out;
// unsupported records are listed at the top level.
func NewTree(records []*Record) *Tree {
	t := &Tree{
		records: map[string]*Record{},
		parent:  map[string]string{},
		depth:   map[string]int{},
		sortKey: map[string]string{},
		child:   map[string][]string{},
		items:   map[string][]string{},
	}
	for _, r := range records {
		// Device records never appear in any list, count, search or selection.
		if r != nil && r.Kind != RecordTombstone && r.Kind != RecordDevice {
			t.records[r.Meta.ID] = r
		}
	}
	t.resolveParents()
	for id, r := range t.records {
		t.sortKey[id] = foldText(t.name(id))
		switch r.Kind {
		case RecordFolder:
			p := t.parent[id]
			t.child[p] = append(t.child[p], id)
		case RecordItem:
			f := ""
			if r.Item.FolderID != nil && t.isFolder(*r.Item.FolderID) {
				f = *r.Item.FolderID
			}
			t.items[f] = append(t.items[f], id)
		case RecordUnsupported:
			t.items[""] = append(t.items[""], id)
		}
	}
	for k := range t.child {
		slices.SortFunc(t.child[k], t.byName)
	}
	for k := range t.items {
		slices.SortFunc(t.items[k], t.byName)
	}
	return t
}

func (t *Tree) isFolder(id string) bool {
	r, ok := t.records[id]
	return ok && r.Kind == RecordFolder
}

// declaredParent is the stored parent if it is a live folder, else "".
func (t *Tree) declaredParent(id string) string {
	p := t.records[id].Folder.ParentID
	if p == nil || *p == id || !t.isFolder(*p) {
		return ""
	}
	return *p
}

// resolveParents computes every folder's effective parent and depth in O(n).
// A loop is broken at its smallest ID, so every device gets the same tree.
func (t *Tree) resolveParents() {
	ids := make([]string, 0, len(t.records))
	for id, r := range t.records {
		if r.Kind == RecordFolder {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	resolved := map[string]bool{}
	for _, start := range ids {
		var path []string
		onPath := map[string]int{} // id → index in path
		cur := start
		for cur != "" && !resolved[cur] {
			if i, seen := onPath[cur]; seen {
				// Break the loop path[i:] at its smallest ID.
				loop := path[i:]
				root := slices.Min(loop)
				t.parent[root], t.depth[root], resolved[root] = "", 0, true
				// Walk again from the start; the loop is now open.
				path, onPath, cur = path[:0], map[string]int{}, start
				continue
			}
			onPath[cur] = len(path)
			path = append(path, cur)
			cur = t.declaredParent(cur)
		}
		d := 0
		if cur != "" {
			d = t.depth[cur] + 1
		}
		for i := len(path) - 1; i >= 0; i-- {
			id := path[i]
			t.parent[id], t.depth[id], resolved[id] = cur, d, true
			cur, d = id, d+1
		}
	}
}

// byName sorts A to Z, ignoring case.
func (t *Tree) byName(a, b string) int {
	return cmp.Or(strings.Compare(t.sortKey[a], t.sortKey[b]), strings.Compare(a, b))
}

func (t *Tree) name(id string) string {
	switch r := t.records[id]; {
	case r == nil:
		return ""
	case r.Kind == RecordFolder:
		return r.Folder.Name
	case r.Kind == RecordItem:
		return r.Item.Name
	}
	return ""
}

// Record returns the live record with this ID, or nil.
func (t *Tree) Record(id string) *Record { return t.records[id] }

// Views. They never contain hidden values.

type FolderInfo struct {
	ID       string
	Name     string
	ParentID *string // effective parent; nil = top level (orphans too)
	Depth    int
	Items    int    // items directly in this folder
	AllItems int    // items here and in every folder below
	Rev      string // needed to rename or move the folder
}

// ListTree returns every folder depth-first, siblings sorted by name, with counts.
func (t *Tree) ListTree() []FolderInfo {
	all := t.allItemCounts()
	var out []FolderInfo
	stack := slices.Clone(t.child[""])
	slices.Reverse(stack)
	visited := map[string]bool{}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[id] {
			continue
		}
		visited[id] = true
		fi := FolderInfo{ID: id, Name: t.records[id].Folder.Name, Depth: t.depth[id],
			Items: len(t.items[id]), AllItems: all[id], Rev: Rev(t.records[id])}
		if p := t.parent[id]; p != "" {
			fi.ParentID = &p
		}
		out = append(out, fi)
		kids := t.child[id]
		for i := len(kids) - 1; i >= 0; i-- {
			stack = append(stack, kids[i])
		}
	}
	return out
}

// allItemCounts adds item counts bottom-up.
func (t *Tree) allItemCounts() map[string]int {
	ids := make([]string, 0, len(t.parent))
	for id := range t.parent {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Compare(t.depth[b], t.depth[a]) })
	all := map[string]int{}
	for _, id := range ids {
		all[id] += len(t.items[id])
		if p := t.parent[id]; p != "" {
			all[p] += all[id]
		}
	}
	return all
}

// ItemSummary is one row of an item list. It never contains a hidden value.
type ItemSummary struct {
	ID          string
	Name        string
	Subtitle    string
	Unsupported bool   // written by a newer Vossken; Name and Subtitle are empty
	Rev         string // needed to change or delete the record
	Icon        string // "" for unsupported records

	// CreatedAt and ModifiedAt in SortableTime form, for sorting on the device; "" when unknown.
	CreatedAt  string
	ModifiedAt string
}

// sortableLayout is fixed-width UTC, so values compare as plain strings.
const sortableLayout = "2006-01-02T15:04:05.000000000Z"

// SortableTime returns an RFC 3339 timestamp in sortableLayout, or "" if invalid.
func SortableTime(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(sortableLayout)
}

// ListItems returns the items directly in folderID (nil = top level, which also
// holds orphans and unsupported records), sorted by name.
func (t *Tree) ListItems(folderID *string) ([]ItemSummary, error) {
	key := ""
	if folderID != nil {
		if !t.isFolder(*folderID) {
			return nil, ErrNotFound
		}
		key = *folderID
	}
	out := make([]ItemSummary, 0, len(t.items[key]))
	for _, id := range t.items[key] {
		out = append(out, Summarize(t.records[id]))
	}
	return out, nil
}

// Summarize builds the list row for one record. The subtitle is the first visible
// non-empty field (or its Summary); if there is none it says how many fields are
// hidden. It never contains part of a hidden value.
func Summarize(r *Record) ItemSummary {
	modified := SortableTime(r.Meta.ModifiedAt)
	if r.Kind != RecordItem {
		return ItemSummary{ID: r.Meta.ID, Unsupported: r.Kind == RecordUnsupported, Rev: Rev(r), ModifiedAt: modified}
	}
	s := ItemSummary{ID: r.Meta.ID, Name: r.Item.Name, Rev: Rev(r), Icon: Icon(r.Item.Fields),
		CreatedAt: SortableTime(r.Item.CreatedAt), ModifiedAt: modified}
	hidden := 0
	for _, f := range r.Item.Fields {
		switch {
		case f.IsHidden():
			hidden++
		case f.IsStructured():
			if s.Subtitle = f.Summary(); s.Subtitle != "" {
				return s
			}
			hidden++ // a key without a file name
		case f.Value != "":
			s.Subtitle = f.Value
			return s
		}
	}
	switch {
	case hidden == 1:
		s.Subtitle = "1 hidden field"
	case hidden > 1:
		s.Subtitle = strconv.Itoa(hidden) + " hidden fields"
	}
	return s
}

// Checks for folder changes. The store applies the result.

var (
	ErrNotFound        = &Error{Code: CodeNotFound, Msg: "The entry was not found"}
	ErrFolderNameTaken = &Error{Code: CodeInvalidArgument, Msg: "A folder with this name already exists here"}
	ErrFolderNameEmpty = &Error{Code: CodeInvalidArgument, Msg: "The folder name must not be empty"}
	ErrMoveIntoItself  = &Error{Code: CodeInvalidArgument, Msg: "A folder can't be moved into itself or a folder inside it"}
)

// CheckFolderName checks a name for a new or renamed folder in parentID. Names
// compare like a file system (NFC + case folding) but are stored as typed. selfID
// is the folder being renamed ("" for a new one), so it can change its own case.
func (t *Tree) CheckFolderName(name string, parentID *string, selfID string) error {
	if err := checkFolderNameShape(name); err != nil {
		return err
	}
	p := ""
	if parentID != nil {
		if !t.isFolder(*parentID) {
			return ErrNotFound
		}
		p = *parentID
	}
	for _, sib := range t.child[p] {
		if sib != selfID && sameFolderName(t.records[sib].Folder.Name, name) {
			return ErrFolderNameTaken
		}
	}
	return nil
}

const maxFolderNameBytes = 255

var ErrFolderNameTooLong = &Error{Code: CodeInvalidArgument, Msg: "The folder name must not be longer than 255 bytes"}

func checkFolderNameShape(name string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return ErrFolderNameEmpty
	case len(norm.NFC.String(name)) > maxFolderNameBytes:
		return ErrFolderNameTooLong
	}
	return nil
}

// sameFolderName compares after NFC and case folding. Known limit: simple case
// folding treats "ß" and "SS" as different.
func sameFolderName(a, b string) bool {
	return strings.EqualFold(norm.NFC.String(a), norm.NFC.String(b))
}

// CheckMove checks moving a record into newParentID. A folder can't move into
// itself or below itself, and the name must be free there.
func (t *Tree) CheckMove(id string, newParentID *string) error {
	r := t.records[id]
	if r == nil || (r.Kind != RecordFolder && r.Kind != RecordItem) {
		return ErrNotFound
	}
	if newParentID != nil && !t.isFolder(*newParentID) {
		return ErrNotFound
	}
	if r.Kind == RecordItem {
		return nil
	}
	if newParentID != nil {
		// Walking up from the new parent and reaching id means it's a descendant.
		for cur, steps := *newParentID, 0; cur != ""; cur, steps = t.parent[cur], steps+1 {
			if cur == id {
				return ErrMoveIntoItself
			}
			if steps > len(t.parent) { // can't happen, but fail closed
				return ErrMoveIntoItself
			}
		}
	}
	return t.CheckFolderName(r.Folder.Name, newParentID, id)
}

// DeleteCounts is what a folder delete removes.
type DeleteCounts struct {
	Folders int // including the folder itself
	Items   int
}

// DeletePlan lists what a folder delete tombstones: the folder and everything
// below it. Unsupported records are never included.
func (t *Tree) DeletePlan(folderID string) ([]string, DeleteCounts, error) {
	if !t.isFolder(folderID) {
		return nil, DeleteCounts{}, ErrNotFound
	}
	var ids []string
	var c DeleteCounts
	visited := map[string]bool{}
	stack := []string{folderID}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if visited[f] {
			continue
		}
		visited[f] = true
		ids = append(ids, f)
		c.Folders++
		for _, it := range t.items[f] {
			if t.records[it].Kind == RecordItem {
				ids = append(ids, it)
				c.Items++
			}
		}
		stack = append(stack, t.child[f]...)
	}
	return ids, c, nil
}

// FolderStats returns what deleting folderID would remove.
func (t *Tree) FolderStats(folderID string) (DeleteCounts, error) {
	_, c, err := t.DeletePlan(folderID)
	return c, err
}

// DeleteFolder seals tombstones for the folder and everything below it. All or
// nothing; the store writes them in one transaction.
func (v *Vault) DeleteFolder(device string, t *Tree, folderID string) ([]SealedRecord, DeleteCounts, error) {
	ids, c, err := t.DeletePlan(folderID)
	if err != nil {
		return nil, DeleteCounts{}, err
	}
	out := make([]SealedRecord, 0, len(ids))
	for _, id := range ids {
		sr, err := v.DeleteRecord(device, t.records[id])
		if err != nil {
			return nil, DeleteCounts{}, err
		}
		out = append(out, sr)
	}
	return out, c, nil
}

// Rev is a record's version for optimistic concurrency (its canonical version
// vector). A change based on another rev is refused with ErrRecordChanged.
func Rev(r *Record) string { return r.Meta.VersionVector.String() }
