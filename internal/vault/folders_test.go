package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func rid(n int) string { return fmt.Sprintf("%032x", n) }

func ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func folderRec(id, name, parent string) *Record {
	return &Record{Meta: RecordMeta{ID: id}, Kind: RecordFolder, Folder: &Folder{Name: name, ParentID: ptr(parent)}}
}

func itemRec(id, name, folder string, fields ...Field) *Record {
	return &Record{Meta: RecordMeta{ID: id}, Kind: RecordItem, Item: &Item{Name: name, FolderID: ptr(folder), Fields: fields}}
}

func tombRec(id string) *Record {
	return &Record{Meta: RecordMeta{ID: id, Deleted: true}, Kind: RecordTombstone}
}

// sampleTree:
//
//	work(1) ─ dev(2) ─ go(3)
//	        └ ops(4)
//	home(5)
func sampleTree() []*Record {
	return []*Record{
		folderRec(rid(1), "Work", ""),
		folderRec(rid(2), "Dev", rid(1)),
		folderRec(rid(3), "Go", rid(2)),
		folderRec(rid(4), "Ops", rid(1)),
		folderRec(rid(5), "Home", ""),
		itemRec(rid(10), "GitLab", rid(2)),
		itemRec(rid(11), "Proxy", rid(3)),
		itemRec(rid(12), "Grafana", rid(3)),
		itemRec(rid(13), "Pager", rid(4)),
		itemRec(rid(14), "Wifi", rid(5)),
		itemRec(rid(15), "Bank", ""),
		itemRec(rid(16), "Slack", rid(1)),
	}
}

func treeLine(fs []FolderInfo) string {
	var parts []string
	for _, f := range fs {
		parts = append(parts, fmt.Sprintf("%s/%d/%d/%d", f.Name, f.Depth, f.Items, f.AllItems))
	}
	return strings.Join(parts, " ")
}

func TestListTreeCounts(t *testing.T) {
	tr := NewTree(sampleTree())
	got := treeLine(tr.ListTree())
	want := "Home/0/1/1 Work/0/1/5 Dev/1/1/3 Go/2/2/2 Ops/1/1/1"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	items, err := tr.ListItems(nil)
	if err != nil || len(items) != 1 || items[0].Name != "Bank" {
		t.Fatalf("top level: %+v %v", items, err)
	}
	items, _ = tr.ListItems(ptr(rid(3)))
	if len(items) != 2 || items[0].Name != "Grafana" || items[1].Name != "Proxy" {
		t.Fatalf("Go folder: %+v", items)
	}
	if _, err := tr.ListItems(ptr(rid(10))); !errors.Is(err, ErrNotFound) {
		t.Fatalf("list items of an item: %v", err)
	}
}

func TestListsSortedIgnoringCase(t *testing.T) {
	tr := NewTree([]*Record{
		folderRec(rid(1), "work", ""),
		folderRec(rid(2), "Archive", ""),
		folderRec(rid(3), "Zoo", ""),
		itemRec(rid(10), "example.net", ""),
		itemRec(rid(11), "Shop", ""),
		itemRec(rid(12), "GitHub", ""),
		itemRec(rid(13), "github", ""),
	})
	if got, want := treeLine(tr.ListTree()), "Archive/0/0/0 work/0/0/0 Zoo/0/0/0"; got != want {
		t.Errorf("folders: got %s, want %s", got, want)
	}
	items, err := tr.ListItems(nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, it := range items {
		names = append(names, it.Name)
	}
	if got, want := strings.Join(names, " "), "example.net GitHub github Shop"; got != want {
		t.Errorf("items: got %s, want %s", got, want)
	}
}

func TestOrphansAtTopLevel(t *testing.T) {
	recs := []*Record{
		tombRec(rid(1)), // the parent folder was deleted
		folderRec(rid(2), "Child of deleted", rid(1)),
		folderRec(rid(3), "Child of missing", rid(99)),
		folderRec(rid(4), "Child of an item", rid(20)),
		itemRec(rid(20), "Item", ""),
		itemRec(rid(21), "In missing folder", rid(98)),
		itemRec(rid(22), "In item", rid(20)),
		{Meta: RecordMeta{ID: rid(30)}, Kind: RecordUnsupported},
	}
	tr := NewTree(recs)
	for _, f := range tr.ListTree() {
		if f.ParentID != nil || f.Depth != 0 {
			t.Errorf("%s should be top level", f.Name)
		}
	}
	top, _ := tr.ListItems(nil)
	var names []string
	unsupported := 0
	for _, s := range top {
		names = append(names, s.Name)
		if s.Unsupported {
			unsupported++
		}
	}
	if len(top) != 4 || unsupported != 1 {
		t.Fatalf("top level items: %q (unsupported %d)", names, unsupported)
	}
}

func TestFolderLoopsBroken(t *testing.T) {
	recs := []*Record{
		folderRec(rid(1), "Self", rid(1)), // own parent
		folderRec(rid(2), "A", rid(3)),    // A → B → C → A
		folderRec(rid(3), "B", rid(4)),
		folderRec(rid(4), "C", rid(2)),
		folderRec(rid(5), "Below C", rid(4)),
		itemRec(rid(10), "in B", rid(3)),
	}
	done := make(chan *Tree, 1)
	go func() { done <- NewTree(recs) }()
	var tr *Tree
	select {
	case tr = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("NewTree hangs on a folder loop")
	}
	// Smallest ID in the loop (rid(2) = "A") becomes top level.
	got := treeLine(tr.ListTree())
	want := "A/0/0/1 C/1/0/1 B/2/1/1 Below C/2/0/0 Self/0/0/0"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if len(tr.ListTree()) != 5 {
		t.Fatal("a folder disappeared")
	}
	// Same result whatever the input order (all devices agree).
	rev := make([]*Record, len(recs))
	for i := range recs {
		rev[i] = recs[len(recs)-1-i]
	}
	if treeLine(NewTree(rev).ListTree()) != want {
		t.Fatal("loop breaking depends on input order")
	}
	plan, c, err := tr.DeletePlan(rid(2))
	if err != nil || c.Folders != 4 || c.Items != 1 || len(plan) != 5 {
		t.Fatalf("delete plan in a former loop: %v %+v %v", plan, c, err)
	}
}

func TestDeepTreeNoRecursion(t *testing.T) {
	const depth = 200_000
	recs := make([]*Record, 0, depth+1)
	for i := 1; i <= depth; i++ {
		parent := ""
		if i > 1 {
			parent = rid(i - 1)
		}
		recs = append(recs, folderRec(rid(i), "f", parent))
	}
	recs = append(recs, itemRec(rid(depth+1), "deep item", rid(depth)))
	start := time.Now()
	tr := NewTree(recs)
	list := tr.ListTree()
	if len(list) != depth || list[0].AllItems != 1 || list[depth-1].Depth != depth-1 {
		t.Fatalf("deep tree wrong: len %d", len(list))
	}
	if err := tr.CheckMove(rid(1), ptr(rid(depth))); !errors.Is(err, ErrMoveIntoItself) {
		t.Fatalf("move root under deepest: %v", err)
	}
	_, c, err := tr.DeletePlan(rid(1))
	if err != nil || c.Folders != depth || c.Items != 1 {
		t.Fatalf("delete plan: %+v %v", c, err)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("too slow: %v", d)
	}
}

// Hidden values must never appear in any list or tree output.
func TestViewsNeverContainHiddenValues(t *testing.T) {
	secrets := []string{"PW-SECRET-1", "PIN-SECRET-2", "HIDDEN-TEXT-3", "API-SECRET-4", "UNKNOWN-SECRET-5"}
	unknown := Field{ID: "u", Kind: "hologram", Hidden: true, raw: []byte(`{"id":"u","kind":"hologram","secret":"UNKNOWN-SECRET-5"}`)}
	recs := []*Record{
		folderRec(rid(1), "F", ""),
		itemRec(rid(10), "all hidden", rid(1),
			Field{Kind: FieldPassword, Value: secrets[0]}, // always hidden, flag false
			Field{Kind: FieldPIN, Value: secrets[1], Hidden: true},
			Field{Kind: FieldText, Value: secrets[2], Hidden: true},
			unknown),
		itemRec(rid(11), "one hidden", rid(1), Field{Kind: FieldKey, Key: &KeyValue{Value: secrets[3], Encoding: "text"}}),
		itemRec(rid(12), "visible after hidden", rid(1),
			Field{Kind: FieldPassword, Value: secrets[0]},
			Field{Kind: FieldUsername, Value: "sam"},
			Field{Kind: FieldEmail, Value: "later@example.com"}),
		itemRec(rid(13), "no fields", rid(1)),
	}
	tr := NewTree(recs)
	items, _ := tr.ListItems(ptr(rid(1)))
	byName := map[string]string{}
	for _, s := range items {
		byName[s.Name] = s.Subtitle
	}
	want := map[string]string{"all hidden": "4 hidden fields", "one hidden": "1 hidden field",
		"visible after hidden": "sam", "no fields": ""}
	for n, w := range want {
		if byName[n] != w {
			t.Errorf("%s: subtitle %q, want %q", n, byName[n], w)
		}
	}
	out, _ := json.Marshal([]any{items, tr.ListTree()})
	for _, s := range secrets {
		if strings.Contains(string(out), s) || strings.Contains(string(out), s[:6]) {
			t.Fatalf("hidden value %s leaked into a view", s)
		}
	}
}

func TestCheckFolderName(t *testing.T) {
	tr := NewTree(append(sampleTree(), folderRec(rid(6), "Caf\u00e9", "")))
	tests := []struct {
		name   string
		parent string
		self   string
		want   error
	}{
		{"Work", "", "", ErrFolderNameTaken},
		{"work", "", "", ErrFolderNameTaken}, // case-insensitive (like real folders)
		{"WORK", "", rid(1), nil},            // renaming Work to another case of itself
		{"Ünïcode", "", "", nil},
		{strings.Repeat("a", 255), "", "", nil},
		{strings.Repeat("a", 256), "", "", ErrFolderNameTooLong},
		{"Dev", rid(1), "", ErrFolderNameTaken},
		{"Dev", "", "", nil},                       // other parent
		{"Dev", rid(1), rid(2), nil},               // renaming Dev to itself
		{"Cafe\u0301", "", "", ErrFolderNameTaken}, // same after NFC
		{"", "", "", ErrFolderNameEmpty},
		{"  \t", "", "", ErrFolderNameEmpty},
		{"New", rid(99), "", ErrNotFound},
		{"New", rid(10), "", ErrNotFound}, // parent is an item
	}
	for _, tt := range tests {
		if err := tr.CheckFolderName(tt.name, ptr(tt.parent), tt.self); !errors.Is(err, tt.want) && (tt.want != nil || err != nil) {
			t.Errorf("%q in %q: got %v, want %v", tt.name, tt.parent, err, tt.want)
		}
	}
}

func TestCheckMove(t *testing.T) {
	tr := NewTree(append(sampleTree(), folderRec(rid(7), "Dev", rid(5))))
	tests := []struct {
		id, parent string
		want       error
	}{
		{rid(1), rid(1), ErrMoveIntoItself},
		{rid(1), rid(2), ErrMoveIntoItself},
		{rid(1), rid(3), ErrMoveIntoItself}, // grandchild
		{rid(2), rid(4), nil},
		{rid(2), "", nil},
		{rid(2), rid(5), ErrFolderNameTaken}, // Home already has a Dev
		{rid(10), rid(5), nil},               // item
		{rid(10), "", nil},
		{rid(10), rid(99), ErrNotFound},
		{rid(99), "", ErrNotFound},
	}
	for _, tt := range tests {
		err := tr.CheckMove(tt.id, ptr(tt.parent))
		if (tt.want == nil) != (err == nil) || (tt.want != nil && !errors.Is(err, tt.want)) {
			t.Errorf("move %s → %q: got %v, want %v", tt.id[28:], tt.parent, err, tt.want)
		}
		if err != nil && CodeOf(err) != CodeInvalidArgument && CodeOf(err) != CodeNotFound {
			t.Errorf("unexpected code %s", CodeOf(err))
		}
	}
}

func TestDeletePlanSkipsUnsupported(t *testing.T) {
	recs := append(sampleTree(), &Record{Meta: RecordMeta{ID: rid(40)}, Kind: RecordUnsupported})
	tr := NewTree(recs)
	ids, c, err := tr.DeletePlan(rid(1))
	if err != nil {
		t.Fatal(err)
	}
	if c.Folders != 4 || c.Items != 5 || len(ids) != 9 {
		t.Fatalf("counts %+v, ids %d", c, len(ids))
	}
	for _, id := range ids {
		if id == rid(40) || id == rid(5) || id == rid(14) || id == rid(15) {
			t.Fatalf("plan includes %s, which is outside the folder", id)
		}
	}
	if st, _ := tr.FolderStats(rid(2)); st.Folders != 2 || st.Items != 3 {
		t.Fatalf("stats: %+v", st)
	}
	if _, _, err := tr.DeletePlan(rid(10)); !errors.Is(err, ErrNotFound) {
		t.Fatal("delete plan for an item")
	}
}

// End to end with real sealed records: delete seals tombstones for the
// folder and everything below it; all or nothing.
func TestDeleteFolderSealsTombstones(t *testing.T) {
	v, _ := mustCreate(t)
	must := func(sr SealedRecord, err error) SealedRecord {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return sr
	}
	root := must(v.NewFolder(dev1, Folder{Name: "Root"}))
	sub := must(v.NewFolder(dev1, Folder{Name: "Sub", ParentID: &root.Meta.ID}))
	a := must(v.NewItem(dev1, Item{Name: "a", FolderID: &root.Meta.ID}))
	b := must(v.NewItem(dev1, Item{Name: "b", FolderID: &sub.Meta.ID}))
	keep := must(v.NewItem(dev1, Item{Name: "keep"}))
	future := sealPlaintext(t, v, `{"schema":9}`)

	var recs []*Record
	for _, sr := range []SealedRecord{root, sub, a, b, keep, future} {
		recs = append(recs, mustOpen(t, v, sr))
	}
	tr := NewTree(recs)
	out, c, err := v.DeleteFolder(dev2, tr, root.Meta.ID)
	if err != nil {
		t.Fatal(err)
	}
	if c.Folders != 2 || c.Items != 2 || len(out) != 4 {
		t.Fatalf("counts %+v, %d records", c, len(out))
	}
	deleted := map[string]bool{}
	for _, sr := range out {
		rec := mustOpen(t, v, sr)
		if rec.Kind != RecordTombstone || sr.Meta.ModifiedBy != dev2 {
			t.Fatalf("not a tombstone by dev2: %+v", sr.Meta)
		}
		deleted[sr.Meta.ID] = true
	}
	for _, id := range []string{root.Meta.ID, sub.Meta.ID, a.Meta.ID, b.Meta.ID} {
		if !deleted[id] {
			t.Fatalf("%s not deleted", id)
		}
	}
	if deleted[keep.Meta.ID] || deleted[future.Meta.ID] {
		t.Fatal("deleted something outside the folder")
	}

	// Locked → error and no partial result.
	v.Lock()
	out, _, err = v.DeleteFolder(dev2, tr, root.Meta.ID)
	if !errors.Is(err, ErrLocked) || out != nil {
		t.Fatalf("locked: %v, %d records", err, len(out))
	}
}
