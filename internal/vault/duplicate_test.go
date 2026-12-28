package vault

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

const folderA = "fafafafafafafafafafafafafafafafa"

// An item with every interesting field: visible, always-hidden, structured
// secrets, a passkey, a passkey this version can't read (unknown "v"), an
// unknown kind, plus conflictOf and an unknown top-level key.
func richItemPlaintext() string {
	return `{"schema":1,"kind":"item","name":"GitHub","folderId":"` + folderA + `","createdAt":"2026-11-25T10:00:00Z",` +
		`"conflictOf":"cccccccccccccccccccccccccccccccc","fields":[` +
		`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},` +
		`{"id":"k2","kind":"password","label":"PW","value":"PW-SECRET-1","hidden":true},` +
		`{"id":"p1","kind":"passkey","label":"Passkey","value":` + testPasskeyValue(1) + `,"hidden":true},` +
		`{"id":"k3","kind":"key","label":"Key","value":{"value":"KEY-SECRET","encoding":"text","fileName":"id_ed25519"},"hidden":true},` +
		`{"id":"p2","kind":"passkey","label":"Future passkey","value":` + testPasskeyValue(2) + `,"hidden":true},` +
		`{"id":"u1","kind":"hologram","label":"Holo","value":"HOLO-SECRET","hidden":false}` +
		`],"tags":["FUTURE-KEY"]}`
}

func TestDuplicateItem(t *testing.T) {
	v, _ := mustCreate(t)
	fixClock(t, time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	orig := mustOpen(t, v, sealPlaintext(t, v, richItemPlaintext()))
	if orig.Kind != RecordItem || len(orig.Item.Fields) != 6 {
		t.Fatalf("fixture: kind %v, %d fields", orig.Kind, len(orig.Item.Fields))
	}

	fixClock(t, time.Date(2026, 11, 30, 8, 30, 15, 0, time.UTC))
	folder := folderA
	sr, skips, err := v.DuplicateItem(dev2, orig, "GitHub (Kopie)", &folder)
	if err != nil {
		t.Fatal(err)
	}
	if skips != (DuplicateSkips{Passkeys: 2, Unknown: 1}) {
		t.Fatalf("skips: %+v", skips)
	}
	cp := mustOpen(t, v, sr)
	it := cp.Item
	switch {
	case cp.Meta.ID == orig.Meta.ID || crypto.ValidateID(cp.Meta.ID) != nil:
		t.Fatalf("copy ID %q", cp.Meta.ID)
	case it.Name != "GitHub (Kopie)":
		t.Fatalf("name %q", it.Name)
	case it.CreatedAt != "2026-11-30T08:30:15Z":
		t.Fatalf("createdAt %q (must be new)", it.CreatedAt)
	case it.ConflictOf != "":
		t.Fatal("conflictOf copied")
	case it.FolderID == nil || *it.FolderID != folderA:
		t.Fatal("folder not kept")
	case cp.Meta.VersionVector.String() != `{"`+dev2+`":1}`:
		t.Fatalf("vv %s", cp.Meta.VersionVector.String())
	case string(cp.wrappedKey) == string(orig.wrappedKey):
		t.Fatal("copy must have its own item key")
	}
	// Known fields copied in order with values and flags; every ID new.
	wantKinds := []string{FieldUsername, FieldPassword, FieldKey}
	if len(it.Fields) != len(wantKinds) {
		t.Fatalf("copied %d fields", len(it.Fields))
	}
	origIDs := map[string]bool{}
	for _, f := range orig.Item.Fields {
		origIDs[f.ID] = true
	}
	for i, f := range it.Fields {
		if f.Kind != wantKinds[i] || f.IsReadOnly() {
			t.Fatalf("field %d: %+v", i, f)
		}
		if crypto.ValidateID(f.ID) != nil || origIDs[f.ID] {
			t.Fatalf("field %d ID %q: must be a new 32-hex ID", i, f.ID)
		}
	}
	if pw, _ := it.Fields[1].Reveal("value"); pw != "PW-SECRET-1" || !it.Fields[1].IsHidden() {
		t.Fatal("password not copied (or not hidden)")
	}
	if n, _ := it.Fields[2].Reveal("value"); n != "KEY-SECRET" {
		t.Fatal("key not copied")
	}
	// Nothing of the passkeys, the unknown field or the unknown key is in the copy.
	pt := string(plaintextOf(t, v, sr))
	for _, s := range []string{testPasskeyPrivateKey, `"passkey"`, "Y3JlZC1pZA", "github.com", "hologram", "HOLO-SECRET",
		"FUTURE-KEY", "cccccccc"} {
		if strings.Contains(pt, s) {
			t.Errorf("copy plaintext contains %q", s)
		}
	}
	// The original is untouched (DuplicateItem writes nothing; rec unchanged).
	if len(orig.Item.Fields) != 6 || orig.Item.Fields[0].ID != "k1" {
		t.Fatal("original record changed")
	}

	// nil folder → top level. Names: checked like any item name; empty /
	// whitespace-only refused (the core adds no text of its own).
	empty := mustOpen(t, v, must(v.NewItem(dev1, Item{Name: ""})))
	sr2, _, err := v.DuplicateItem(dev1, empty, "Neu", nil)
	if err != nil {
		t.Fatal(err)
	}
	if c := mustOpen(t, v, sr2); c.Item.Name != "Neu" || c.Item.FolderID != nil {
		t.Fatalf("copy: %+v", c.Item)
	}
	for _, name := range []string{"", " ", "\t\n", "\u00a0\u3000"} {
		if _, _, err := v.DuplicateItem(dev1, orig, name, nil); !errors.Is(err, ErrCopyNameEmpty) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if _, _, err := v.DuplicateItem(dev1, orig, "bad\xff", nil); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("invalid UTF-8 name: %v", err)
	}
	if sr3, _, err := v.DuplicateItem(dev1, orig, "  spaced  ", nil); err != nil || mustOpen(t, v, sr3).Item.Name != "  spaced  " {
		t.Errorf("name must be stored as given: %v", err)
	}
}

func TestDuplicateRefusesNonItems(t *testing.T) {
	v, _ := mustCreate(t)
	folder := mustOpen(t, v, must(v.NewFolder(dev1, Folder{Name: "F"})))
	item := mustOpen(t, v, must(v.NewItem(dev1, sampleItem())))
	tomb := mustOpen(t, v, must(v.DeleteRecord(dev1, item)))
	unsupported := mustOpen(t, v, sealPlaintext(t, v, `{"schema":2,"kind":"item","name":"future"}`))
	if unsupported.Kind != RecordUnsupported {
		t.Fatal("fixture not unsupported")
	}
	for name, tc := range map[string]struct {
		rec  *Record
		code Code
	}{
		"folder":      {folder, CodeInvalidArgument},
		"tombstone":   {tomb, CodeNotFound},
		"unsupported": {unsupported, CodeInvalidArgument},
		"nil":         {nil, CodeInvalidArgument},
	} {
		if _, _, err := v.DuplicateItem(dev1, tc.rec, "copy", nil); CodeOf(err) != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	v.Lock()
	if _, _, err := v.DuplicateItem(dev1, item, "copy", nil); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
}

// Read-only fields (passkeys, unknown kinds) can be REMOVED, never edited,
// replaced, kept into another field or re-created under their ID.
func TestRemoveReadOnlyFields(t *testing.T) {
	v, _ := mustCreate(t)
	rec := mustOpen(t, v, sealPlaintext(t, v, richItemPlaintext()))
	editable := editableOf(rec.Item.Fields)
	pkRaw := `{"id":"p1","kind":"passkey","label":"Passkey","value":` + testPasskeyValue(1) + `,"hidden":true}`
	futureRaw := `{"id":"p2","kind":"passkey","label":"Future passkey","value":` + testPasskeyValue(2) + `,"hidden":true}`
	unknownRaw := `{"id":"u1","kind":"hologram","label":"Holo","value":"HOLO-SECRET","hidden":false}`

	// Remove the passkey: gone as a whole; the other read-only fields stay byte-for-byte.
	sr, err := v.UpdateItemRemoving(dev1, rec, Item{Name: "GitHub", Fields: editable}, []string{"p1"})
	if err != nil {
		t.Fatal(err)
	}
	pt := string(plaintextOf(t, v, sr))
	if strings.Contains(pt, pkRaw) || !strings.Contains(pt, futureRaw) || !strings.Contains(pt, unknownRaw) {
		t.Fatalf("after removing p1:\n%s", pt)
	}
	got := mustOpen(t, v, sr)
	if ids := fieldIDs(got.Item.Fields); ids != "k1,k2,k3,p2,u1" {
		t.Fatalf("fields after remove: %s", ids)
	}

	// Remove the rest of the read-only fields in one change.
	sr2, err := v.UpdateItemRemoving(dev1, got, Item{Name: "GitHub", Fields: editableOf(got.Item.Fields)}, []string{"u1", "p2"})
	if err != nil {
		t.Fatal(err)
	}
	if ids := fieldIDs(mustOpen(t, v, sr2).Item.Fields); ids != "k1,k2,k3" {
		t.Fatalf("fields: %s", ids)
	}
	if pt := string(plaintextOf(t, v, sr2)); strings.Contains(pt, "passkey") || strings.Contains(pt, "HOLO") {
		t.Fatalf("read-only data left: %s", pt)
	}

	// Refused (ErrFieldNotRemovable): editable field, unknown ID, duplicate, empty.
	for name, remove := range map[string][]string{
		"editable field": {"k1"},
		"no such field":  {"zz"},
		"listed twice":   {"p1", "p1"},
		"empty ID":       {""},
		"one bad of two": {"p1", "k2"},
	} {
		_, err := v.UpdateItemRemoving(dev1, rec, Item{Name: "x", Fields: editable}, remove)
		if !errors.Is(err, ErrFieldNotRemovable) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A passkey's value can't be changed or replaced through an update —
	// not even together with its removal (no reuse of its ID).
	newPK := Field{ID: "p1", Kind: FieldPasskey, Label: "Passkey", Value: "REPLACED-SECRET"}
	cases := map[string]struct {
		fields []Field
		remove []string
	}{
		"edit passkey in place":        {append(slices.Clone(editable), newPK), nil},
		"send passkey ID as text":      {append(slices.Clone(editable), Field{ID: "p1", Kind: FieldText, Value: "REPLACED-SECRET"}), nil},
		"remove + re-add under its ID": {append(slices.Clone(editable), Field{ID: "p1", Kind: FieldText, Value: "REPLACED-SECRET"}), []string{"p1"}},
		"new passkey field":            {append(slices.Clone(editable), Field{Kind: FieldPasskey, Value: "REPLACED-SECRET"}), nil},
		"send stored passkey back":     {append(slices.Clone(editable), rec.Item.Fields[2]), nil},
		"move passkey to new ID":       {append(slices.Clone(editable), withID(rec.Item.Fields[2], "")), []string{"p1"}},
	}
	for name, tc := range cases {
		_, err := v.UpdateItemRemoving(dev1, rec, Item{Name: "x", Fields: tc.fields}, tc.remove)
		if !errors.Is(err, ErrFieldReadOnly) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), testPasskeyPrivateKey[:12])) {
			t.Errorf("%s: error leaks a value: %q", name, err)
		}
	}
	// NewItem never takes a removal list.
	if _, err := v.NewItem(dev1, Item{Name: "x", Fields: []Field{newPK}}); !errors.Is(err, ErrFieldReadOnly) {
		t.Fatalf("new item with passkey: %v", err)
	}
}

func editableOf(fs []Field) []Field {
	var out []Field
	for _, f := range fs {
		if !f.IsReadOnly() {
			out = append(out, f)
		}
	}
	return out
}

func fieldIDs(fs []Field) string {
	ids := make([]string, len(fs))
	for i, f := range fs {
		ids[i] = f.ID
	}
	return strings.Join(ids, ",")
}

func withID(f Field, id string) Field { f.ID = id; return f }

// List rows carry createdAt and modifiedAt in a form that sorts correctly
// as a plain string (the stored texts don't: RFC3339Nano trims zeros).
func TestSummaryTimestampsSort(t *testing.T) {
	v, _ := mustCreate(t)
	at := func(s string) {
		ts, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			t.Fatal(err)
		}
		fixClock(t, ts)
	}
	// Created: A < B < C. Modified (after edits): C < A < B, with A and B
	// half a second apart inside the same second.
	at("2026-11-30T09:00:00Z")
	a := must(v.NewItem(dev1, Item{Name: "A"}))
	at("2026-11-30T09:00:01Z")
	b := must(v.NewItem(dev1, Item{Name: "B"}))
	at("2026-11-30T09:00:02Z")
	c := must(v.NewItem(dev1, Item{Name: "C"}))
	at("2026-11-30T10:00:00Z")
	a = must(v.UpdateItem(dev1, mustOpen(t, v, a), Item{Name: "A"}))
	at("2026-11-30T10:00:00.5Z")
	b = must(v.UpdateItem(dev1, mustOpen(t, v, b), Item{Name: "B"}))
	if a.Meta.ModifiedAt != "2026-11-30T10:00:00Z" || b.Meta.ModifiedAt != "2026-11-30T10:00:00.5Z" ||
		a.Meta.ModifiedAt < b.Meta.ModifiedAt {
		t.Fatal("fixture: the stored modified_at texts should NOT sort as strings")
	}

	tree := NewTree([]*Record{mustOpen(t, v, a), mustOpen(t, v, b), mustOpen(t, v, c)})
	rows, err := tree.ListItems(nil)
	if err != nil {
		t.Fatal(err)
	}
	order := func(key func(ItemSummary) string) string {
		s := slices.Clone(rows)
		slices.SortFunc(s, func(x, y ItemSummary) int { return strings.Compare(key(x), key(y)) })
		names := make([]string, len(s))
		for i, r := range s {
			names[i] = r.Name
		}
		return strings.Join(names, "")
	}
	if got := order(func(r ItemSummary) string { return r.CreatedAt }); got != "ABC" {
		t.Errorf("by createdAt: %s", got)
	}
	if got := order(func(r ItemSummary) string { return r.ModifiedAt }); got != "CAB" {
		t.Errorf("by modifiedAt: %s", got)
	}
	for _, r := range rows {
		if len(r.CreatedAt) != len(sortableLayout) || len(r.ModifiedAt) != len(sortableLayout) {
			t.Errorf("%s: not fixed width: %q %q", r.Name, r.CreatedAt, r.ModifiedAt)
		}
	}
	if rows[0].Name != "A" || rows[0].CreatedAt != "2026-11-30T09:00:00.000000000Z" ||
		rows[0].ModifiedAt != "2026-11-30T10:00:00.000000000Z" {
		t.Fatalf("row A: %+v", rows[0])
	}
	// Search rows carry the same times.
	if s := tree.Search("b"); len(s) != 1 || s[0].ModifiedAt != "2026-11-30T10:00:00.500000000Z" {
		t.Fatalf("search row: %+v", s)
	}
}

func TestSortableTime(t *testing.T) {
	for in, want := range map[string]string{
		"2026-11-30T10:00:00Z":           "2026-11-30T10:00:00.000000000Z",
		"2026-11-30T10:00:00.5Z":         "2026-11-30T10:00:00.500000000Z",
		"2026-11-30T12:00:00+02:00":      "2026-11-30T10:00:00.000000000Z", // another device's offset → UTC
		"2026-11-30T10:00:00.123456789Z": "2026-11-30T10:00:00.123456789Z",
		"yesterday":                      "",
		"":                               "",
	} {
		if got := SortableTime(in); got != want {
			t.Errorf("SortableTime(%q) = %q, want %q", in, got, want)
		}
	}
	// Unsupported records: no createdAt, modifiedAt from the row.
	v, _ := mustCreate(t)
	u := mustOpen(t, v, sealPlaintext(t, v, `{"schema":2,"kind":"item"}`))
	if s := Summarize(u); !s.Unsupported || s.CreatedAt != "" || s.ModifiedAt == "" {
		t.Fatalf("unsupported summary: %+v", s)
	}
	// An item whose createdAt isn't a time (written elsewhere) → "".
	odd := mustOpen(t, v, sealPlaintext(t, v,
		`{"schema":1,"kind":"item","name":"odd","folderId":null,"createdAt":"yesterday","fields":[]}`))
	if s := Summarize(odd); s.CreatedAt != "" || s.ModifiedAt == "" {
		t.Fatalf("odd createdAt summary: %+v", s)
	}
}

// must is for test fixtures: a failing setup step panics (fails the test).
func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
