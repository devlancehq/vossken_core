package vault

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

const dev1 = "d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1"
const dev2 = "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2"

func fixClock(t *testing.T, ts time.Time) {
	t.Helper()
	orig := now
	now = func() time.Time { return ts }
	t.Cleanup(func() { now = orig })
}

func sampleItem() Item {
	return Item{
		Name: "GitLab",
		Fields: []Field{
			{Kind: FieldUsername, Label: "User", Value: "sam"},
			{Kind: FieldPassword, Label: "Password", Value: "s3cr3t<&>", Hidden: false}, // always hidden
			{Kind: FieldURL, Label: "URL", Value: "https://gitlab.com"},
		},
	}
}

func mustOpen(t *testing.T, v *Vault, sr SealedRecord) *Record {
	t.Helper()
	rec, err := v.OpenRecord(sr)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// plaintextOf decrypts a sealed record without decoding (test helper).
func plaintextOf(t *testing.T, v *Vault, sr SealedRecord) []byte {
	t.Helper()
	itemKey, err := unwrapItemKey(v.keys.accountKey, v.header.VaultID, sr)
	if err != nil {
		t.Fatal(err)
	}
	aad, _ := sr.Meta.AAD(v.header.VaultID)
	pt, err := crypto.Open(itemKey, sr.Blob, aad)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

// sealPlaintext creates a NEW record with arbitrary plaintext — simulates a
// record written by another (e.g. newer) version.
func sealPlaintext(t *testing.T, v *Vault, pt string) SealedRecord {
	t.Helper()
	sr, err := v.sealNew(dev1, []byte(pt))
	if err != nil {
		t.Fatal(err)
	}
	return sr
}

// resealWithMeta seals pt under sr's item key with the given metadata.
func resealWithMeta(t *testing.T, v *Vault, sr SealedRecord, meta RecordMeta, pt []byte) SealedRecord {
	t.Helper()
	itemKey, err := unwrapItemKey(v.keys.accountKey, v.header.VaultID, sr)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := sealBlob(itemKey, pt, meta, v.header.VaultID)
	if err != nil {
		t.Fatal(err)
	}
	return SealedRecord{Meta: meta, WrappedKey: sr.WrappedKey, Blob: blob}
}

func TestItemRoundTrip(t *testing.T) {
	v, _ := mustCreate(t)
	t0 := time.Date(2026, 11, 25, 10, 0, 0, 123456789, time.UTC)
	fixClock(t, t0)

	sr, err := v.NewItem(dev1, sampleItem())
	if err != nil {
		t.Fatal(err)
	}
	if crypto.ValidateID(sr.Meta.ID) != nil || sr.Meta.Deleted || sr.Meta.ModifiedBy != dev1 ||
		sr.Meta.ModifiedAt != "2026-11-25T10:00:00.123456789Z" || sr.Meta.VersionVector.String() != `{"`+dev1+`":1}` {
		t.Fatalf("bad meta: %+v", sr.Meta)
	}
	rec := mustOpen(t, v, sr)
	if rec.Kind != RecordItem || rec.Item.Name != "GitLab" || rec.Item.CreatedAt != "2026-11-25T10:00:00Z" ||
		rec.Item.FolderID != nil || len(rec.Item.Fields) != 3 {
		t.Fatalf("bad item: %+v", rec.Item)
	}
	for _, f := range rec.Item.Fields {
		if crypto.ValidateID(f.ID) != nil || f.IsUnknown() {
			t.Fatalf("bad field %+v", f)
		}
	}
	pw := rec.Item.Fields[1]
	if pw.Value != "s3cr3t<&>" || !pw.Hidden || !pw.IsHidden() {
		t.Fatalf("password field must be stored hidden: %+v", pw)
	}
	if rec.Item.Fields[0].IsHidden() {
		t.Fatal("username must not be hidden")
	}
	// No HTML escaping in the stored JSON.
	if !bytes.Contains(plaintextOf(t, v, sr), []byte(`"s3cr3t<&>"`)) {
		t.Fatal("value was escaped")
	}
}

func TestFolderRoundTrip(t *testing.T) {
	v, _ := mustCreate(t)
	parent, err := v.NewFolder(dev1, Folder{Name: "Work"})
	if err != nil {
		t.Fatal(err)
	}
	pid := parent.Meta.ID
	child, err := v.NewFolder(dev1, Folder{Name: "Dev", ParentID: &pid})
	if err != nil {
		t.Fatal(err)
	}
	rec := mustOpen(t, v, child)
	if rec.Kind != RecordFolder || rec.Folder.Name != "Dev" || *rec.Folder.ParentID != pid {
		t.Fatalf("bad folder: %+v", rec.Folder)
	}
	up, err := v.UpdateFolder(dev2, rec, Folder{Name: "Development"})
	if err != nil {
		t.Fatal(err)
	}
	rec2 := mustOpen(t, v, up)
	if rec2.Folder.Name != "Development" || rec2.Folder.ParentID != nil || rec2.Folder.CreatedAt != rec.Folder.CreatedAt {
		t.Fatalf("bad update: %+v", rec2.Folder)
	}
	if _, err := v.UpdateItem(dev1, rec2, sampleItem()); !errors.Is(err, ErrWrongRecordKind) {
		t.Fatalf("UpdateItem on folder: %v", err)
	}
}

func TestEditKeepsIdentityAndCreatedAt(t *testing.T) {
	v, _ := mustCreate(t)
	fixClock(t, time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC))
	sr, _ := v.NewItem(dev1, sampleItem())
	rec := mustOpen(t, v, sr)

	fixClock(t, time.Date(2026, 6, 1, 9, 30, 0, 5, time.UTC))
	edit := Item{Name: "GitLab (work)", CreatedAt: "1999-01-01T00:00:00Z", Fields: rec.Item.Fields} // CreatedAt input ignored
	edit.Fields[0].Value = "samuel"
	sr2, err := v.UpdateItem(dev2, rec, edit)
	if err != nil {
		t.Fatal(err)
	}
	if sr2.Meta.ID != sr.Meta.ID || !bytes.Equal(sr2.WrappedKey, sr.WrappedKey) {
		t.Fatal("ID or item key changed by an edit")
	}
	if sr2.Meta.VersionVector.String() != `{"`+dev1+`":1,"`+dev2+`":1}` || sr2.Meta.ModifiedBy != dev2 ||
		sr2.Meta.ModifiedAt != "2026-06-01T09:30:00.000000005Z" {
		t.Fatalf("bad meta: %+v", sr2.Meta)
	}
	if sr2.Meta.VersionVector.Compare(sr.Meta.VersionVector) != After {
		t.Fatal("edit must be after the original")
	}
	rec2 := mustOpen(t, v, sr2)
	if rec2.Item.CreatedAt != "2026-01-01T08:00:00Z" {
		t.Fatalf("createdAt changed: %s", rec2.Item.CreatedAt)
	}
	if rec2.Item.Name != "GitLab (work)" || rec2.Item.Fields[0].Value != "samuel" ||
		rec2.Item.Fields[0].ID != rec.Item.Fields[0].ID {
		t.Fatalf("edit not applied: %+v", rec2.Item)
	}

	// Several more edits: createdAt still the same.
	for i := range 3 {
		fixClock(t, time.Date(2027, 1, 1, 0, 0, i, 0, time.UTC))
		next, err := v.UpdateItem(dev1, rec2, Item{Name: "x", Fields: rec2.Item.Fields})
		if err != nil {
			t.Fatal(err)
		}
		rec2 = mustOpen(t, v, next)
	}
	if rec2.Item.CreatedAt != "2026-01-01T08:00:00Z" {
		t.Fatal("createdAt changed after several edits")
	}
}

func TestDeleteRecord(t *testing.T) {
	v, _ := mustCreate(t)
	sr, _ := v.NewItem(dev1, sampleItem())
	rec := mustOpen(t, v, sr)
	ts, err := v.DeleteRecord(dev1, rec)
	if err != nil {
		t.Fatal(err)
	}
	if !ts.Meta.Deleted || ts.Meta.ID != sr.Meta.ID || !bytes.Equal(ts.WrappedKey, sr.WrappedKey) {
		t.Fatalf("bad tombstone meta: %+v", ts.Meta)
	}
	if pt := plaintextOf(t, v, ts); string(pt) != `{"deleted":true}` {
		t.Fatalf("tombstone plaintext: %s", pt)
	}
	trec := mustOpen(t, v, ts)
	if trec.Kind != RecordTombstone || trec.Item != nil {
		t.Fatal("not a tombstone")
	}
	if _, err := v.UpdateItem(dev1, trec, sampleItem()); !errors.Is(err, ErrRecordDeleted) || CodeOf(err) != CodeNotFound {
		t.Fatalf("edit tombstone: %v", err)
	}
	if _, err := v.DeleteRecord(dev1, trec); !errors.Is(err, ErrRecordDeleted) {
		t.Fatalf("delete tombstone: %v", err)
	}
}

func TestRecordCallsWhenLocked(t *testing.T) {
	v, _ := mustCreate(t)
	sr, _ := v.NewItem(dev1, sampleItem())
	rec := mustOpen(t, v, sr)
	v.Lock()
	if _, err := v.NewItem(dev1, sampleItem()); !errors.Is(err, ErrLocked) {
		t.Fatalf("NewItem: %v", err)
	}
	if _, err := v.OpenRecord(sr); !errors.Is(err, ErrLocked) {
		t.Fatalf("OpenRecord: %v", err)
	}
	if _, err := v.UpdateItem(dev1, rec, sampleItem()); !errors.Is(err, ErrLocked) {
		t.Fatalf("UpdateItem: %v", err)
	}
}

func TestInputValidation(t *testing.T) {
	v, _ := mustCreate(t)
	bad := "not-an-id"
	tests := map[string]Item{
		"invalid UTF-8 name":  {Name: "a\xffb"},
		"invalid folder ID":   {Name: "x", FolderID: &bad},
		"unknown field kind":  {Name: "x", Fields: []Field{{Kind: "hologram"}}},
		"duplicate field IDs": {Name: "x", Fields: []Field{{ID: "f", Kind: FieldText}, {ID: "f", Kind: FieldText}}},
		"long field ID":       {Name: "x", Fields: []Field{{ID: strings.Repeat("a", 65), Kind: FieldText}}},
		"invalid UTF-8 value": {Name: "x", Fields: []Field{{Kind: FieldNote, Value: "\xc3"}}},
	}
	for name, it := range tests {
		if _, err := v.NewItem(dev1, it); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := v.NewItem("bad-device", sampleItem()); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("bad device: %v", err)
	}
	if _, err := v.NewFolder(dev1, Folder{Name: "x", ParentID: &bad}); CodeOf(err) != CodeInvalidArgument {
		t.Errorf("bad parent: %v", err)
	}
}

// Every way to change a stored record must fail with TAMPERED.
func TestRecordTamper(t *testing.T) {
	v, _ := mustCreate(t)
	a1, _ := v.NewItem(dev1, sampleItem())
	b, _ := v.NewItem(dev1, Item{Name: "other"})
	a2, err := v.UpdateItem(dev1, mustOpen(t, v, a1), Item{Name: "edited"})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := mustCreate(t) // a different vault

	clone := func(sr SealedRecord) SealedRecord {
		sr.WrappedKey, sr.Blob = bytes.Clone(sr.WrappedKey), bytes.Clone(sr.Blob)
		return sr
	}
	bumped, _ := a2.Meta.VersionVector.Bump(dev2)

	cases := map[string]func() SealedRecord{
		"id changed":          func() SealedRecord { s := clone(a2); s.Meta.ID = b.Meta.ID; return s },
		"id malformed":        func() SealedRecord { s := clone(a2); s.Meta.ID = "x|y"; return s },
		"vv changed":          func() SealedRecord { s := clone(a2); s.Meta.VersionVector = bumped; return s },
		"vv rolled back":      func() SealedRecord { s := clone(a2); s.Meta.VersionVector = a1.Meta.VersionVector; return s },
		"deleted flipped":     func() SealedRecord { s := clone(a2); s.Meta.Deleted = true; return s },
		"modifiedAt changed":  func() SealedRecord { s := clone(a2); s.Meta.ModifiedAt = "2030-01-01T00:00:00Z"; return s },
		"modifiedAt reformat": func() SealedRecord { s := clone(a2); s.Meta.ModifiedAt = reformat(a2.Meta.ModifiedAt); return s },
		"modifiedBy changed":  func() SealedRecord { s := clone(a2); s.Meta.ModifiedBy = dev2; return s },
		"blob from b":         func() SealedRecord { s := clone(a2); s.Blob = bytes.Clone(b.Blob); return s },
		"wrapped key from b":  func() SealedRecord { s := clone(a2); s.WrappedKey = bytes.Clone(b.WrappedKey); return s },
		"old blob put back":   func() SealedRecord { s := clone(a2); s.Blob = bytes.Clone(a1.Blob); return s },
		"blob version byte":   func() SealedRecord { s := clone(a2); s.Blob[0] = 0x02; return s },
		"key version byte":    func() SealedRecord { s := clone(a2); s.WrappedKey[0] = 0x02; return s },
		"blob truncated":      func() SealedRecord { s := clone(a2); s.Blob = s.Blob[:len(s.Blob)-1]; return s },
		"blob empty":          func() SealedRecord { s := clone(a2); s.Blob = nil; return s },
		"key empty":           func() SealedRecord { s := clone(a2); s.WrappedKey = nil; return s },
	}
	for i := 1; i < len(a2.Blob); i += 7 {
		cases["blob bit flip "+itoa(i)] = func() SealedRecord { s := clone(a2); s.Blob[i] ^= 0x10; return s }
	}
	for i := 1; i < len(a2.WrappedKey); i += 5 {
		cases["key bit flip "+itoa(i)] = func() SealedRecord { s := clone(a2); s.WrappedKey[i] ^= 0x01; return s }
	}
	for name, mk := range cases {
		if _, err := v.OpenRecord(mk()); CodeOf(err) != CodeTampered {
			t.Errorf("%s: got %v (%s)", name, err, CodeOf(err))
		}
	}
	// Same untouched record in another vault.
	if _, err := other.OpenRecord(a2); CodeOf(err) != CodeTampered {
		t.Errorf("other vault: %v", err)
	}
	// Deleted flag that doesn't match the (authentic) plaintext.
	tomb := a2.Meta
	tomb.Deleted = true
	if _, err := v.OpenRecord(resealWithMeta(t, v, a2, tomb, []byte(`{"schema":1,"kind":"item"}`))); CodeOf(err) != CodeTampered {
		t.Errorf("deleted=true with item plaintext: %v", err)
	}
	if _, err := v.OpenRecord(resealWithMeta(t, v, a2, a2.Meta, []byte(`{"deleted":true}`))); CodeOf(err) != CodeTampered {
		t.Errorf("deleted=false with tombstone plaintext: %v", err)
	}
	// The untouched record still opens.
	mustOpen(t, v, a2)
}

// reformat writes the same instant differently (e.g. with an offset).
func reformat(ts string) string {
	tm, _ := time.Parse(time.RFC3339Nano, ts)
	return tm.In(time.FixedZone("x", 3600)).Format(time.RFC3339Nano)
}

func itoa(i int) string { return strconv.Itoa(i) }

// Records written by a newer version are kept exactly and can't be edited.
func TestUnsupportedRecordsKeptUntouched(t *testing.T) {
	v, _ := mustCreate(t)
	for name, pt := range map[string]string{
		"schema 2":           `{"schema":2,"kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"schema as string":   `{"schema":"1","kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"schema 1.0":         `{"schema":1.0,"kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"kind card":          `{"schema":1,"kind":"card","name":"x","number":"4111"}`,
		"upper-case key":     `{"schema":1,"kind":"item","NAME":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"missing fields key": `{"schema":1,"kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z"}`,
		"wrong value type":   `{"schema":1,"kind":"item","name":5,"folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"duplicate key":      `{"schema":1,"kind":"item","name":"a","name":"b","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[]}`,
		"fields not array":   `{"schema":1,"kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":{}}`,
		"trailing data":      `{"schema":1,"kind":"folder","name":"x","parentId":null,"createdAt":"2026-01-01T00:00:00Z"} {}`,
		"not an object":      `[1,2,3]`,
		"not JSON":           "\x00\x01binary",
		"whitespace format":  "{ \"schema\": 3 }\n",
	} {
		t.Run(name, func(t *testing.T) {
			sr := sealPlaintext(t, v, pt)
			rec := mustOpen(t, v, sr)
			if rec.Kind != RecordUnsupported || rec.Item != nil || rec.Folder != nil {
				t.Fatalf("kind %v", rec.Kind)
			}
			if string(rec.raw) != pt {
				t.Fatal("plaintext not kept byte-for-byte")
			}
			for op, err := range map[string]error{
				"UpdateItem":   second(v.UpdateItem(dev1, rec, sampleItem())),
				"UpdateFolder": second(v.UpdateFolder(dev1, rec, Folder{Name: "x"})),
			} {
				if !errors.Is(err, ErrNeedsNewerVersion) {
					t.Errorf("%s: %v", op, err)
				}
			}
			// Still opens identically (nothing was rewritten).
			if string(plaintextOf(t, v, sr)) != pt {
				t.Fatal("stored plaintext changed")
			}
			// Explicit delete is allowed.
			ts, err := v.DeleteRecord(dev2, rec)
			if err != nil {
				t.Fatalf("delete unsupported: %v", err)
			}
			if trec := mustOpen(t, v, ts); trec.Kind != RecordTombstone {
				t.Fatalf("not a tombstone: %v", trec.Kind)
			}
		})
	}
}

func second[T any](_ T, err error) error { return err }

// Unknown field kinds survive edits of other fields byte-for-byte, in place.
func TestUnknownFieldKeptByteForByte(t *testing.T) {
	v, _ := mustCreate(t)
	// Odd spacing, HTML characters and escapes on purpose: encoding/json
	// would rewrite all of these if it re-encoded the field.
	unknownA := `{"id":"u1", "kind":"hologram","label":"<2FA>","secret":"JBSW\u0059","value":"x","hidden":false}`
	unknownB := `{"id":"u2","kind":"passkey","rpId":"example.com"}`
	notObject := `42`
	pt := `{"schema":1,"kind":"item","name":"Bank","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[` +
		`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},` +
		unknownA + `,` +
		`{"id":"k2","kind":"password","label":"PW","value":"old","hidden":false},` +
		unknownB + `,` + notObject +
		`]}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	if rec.Kind != RecordItem || len(rec.Item.Fields) != 5 {
		t.Fatalf("kind %v fields %d", rec.Kind, len(rec.Item.Fields))
	}
	u := rec.Item.Fields[1]
	if !u.IsUnknown() || !u.IsHidden() || u.Value != "" || u.ID != "u1" || u.Kind != "hologram" || u.Label != "<2FA>" {
		t.Fatalf("unknown field exposed wrongly: %+v", u)
	}
	if !rec.Item.Fields[2].IsHidden() {
		t.Fatal("password with hidden:false must be hidden")
	}

	// Edit the known fields only (the app sends back just the known ones).
	known := []Field{rec.Item.Fields[0], rec.Item.Fields[2]}
	known[1].Value = "new"
	sr2, err := v.UpdateItem(dev1, rec, Item{Name: "Bank (new)", Fields: known})
	if err != nil {
		t.Fatal(err)
	}
	got := string(plaintextOf(t, v, sr2))
	want := `{"schema":1,"kind":"item","name":"Bank (new)","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[` +
		`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},` +
		unknownA + `,` +
		`{"id":"k2","kind":"password","label":"PW","value":"new","hidden":true},` +
		unknownB + `,` + notObject +
		`]}`
	if got != want {
		t.Fatalf("plaintext after edit:\n%s\nwant\n%s", got, want)
	}

	// Removing all known fields keeps the unknown ones (in order).
	rec2 := mustOpen(t, v, sr2)
	sr3, err := v.UpdateItem(dev1, rec2, Item{Name: "Bank"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, sr3)); !strings.HasSuffix(got, `"fields":[`+unknownA+`,`+unknownB+`,`+notObject+`]}`) {
		t.Fatalf("unknown fields lost: %s", got)
	}

	// Unknown fields can't be edited or removed through their ID.
	edit := []Field{{ID: "u1", Kind: FieldText, Value: "hacked"}}
	if _, err := v.UpdateItem(dev1, rec2, Item{Name: "x", Fields: edit}); !errors.Is(err, ErrFieldReadOnly) {
		t.Fatalf("editing an unknown field: %v", err)
	}
	if _, err := v.UpdateItem(dev1, rec2, Item{Name: "x", Fields: []Field{rec2.Item.Fields[1]}}); !errors.Is(err, ErrFieldReadOnly) {
		t.Fatalf("sending an unknown field back: %v", err)
	}
}

func TestMergeFieldsPositions(t *testing.T) {
	u := func(id string) Field { return Field{ID: id, Hidden: true, raw: []byte(`{"id":"` + id + `"}`)} }
	k := func(id string) Field { return Field{ID: id, Kind: FieldText} }
	ids := func(fs []Field) string {
		var s []string
		for _, f := range fs {
			s = append(s, f.ID)
		}
		return strings.Join(s, ",")
	}
	old := []Field{k("a"), u("U1"), k("b"), k("c"), u("U2")}
	tests := []struct {
		name  string
		input []Field
		want  string
	}{
		{"same known fields", []Field{k("a"), k("b"), k("c")}, "a,U1,b,c,U2"},
		{"reordered", []Field{k("c"), k("a"), k("b")}, "c,U1,a,b,U2"},
		{"one removed", []Field{k("a"), k("c")}, "a,U1,c,U2"},
		{"all removed", nil, "U1,U2"},
		{"one added", []Field{k("a"), k("b"), k("c"), k("d")}, "a,U1,b,c,U2,d"},
	}
	for _, tt := range tests {
		got, err := mergeFields(old, tt.input, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ids(got) != tt.want {
			t.Errorf("%s: got %s want %s", tt.name, ids(got), tt.want)
		}
	}
	// New fields get a random ID; always-hidden kinds get Hidden = true.
	got, _ := mergeFields(nil, []Field{{Kind: FieldPIN, Value: "1234"}}, nil)
	if crypto.ValidateID(got[0].ID) != nil || !got[0].Hidden {
		t.Fatalf("new field: %+v", got[0])
	}
}

// Fuzz the plaintext decoder: never panic; unsupported input is kept
// exactly; known items re-encode stably and keep unknown fields' bytes.
func FuzzDecodeRecordPlaintext(f *testing.F) {
	f.Add([]byte(`{"schema":1,"kind":"item","name":"x","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[{"id":"a","kind":"text","label":"l","value":"v","hidden":false},{"id":"u","kind":"new"}]}`))
	f.Add([]byte(`{"schema":1,"kind":"folder","name":"x","parentId":null,"createdAt":"2026-01-01T00:00:00Z"}`))
	f.Add([]byte(`{"schema":2}`))
	f.Add([]byte(`{"deleted":true}`))
	f.Add([]byte(`{"schema":1,"kind":"item","name":"\u003c","folderId":"x","createdAt":"","conflictOf":"y","fields":[1,"s",null,{}]}`))
	f.Fuzz(func(t *testing.T, pt []byte) {
		sr := SealedRecord{Meta: RecordMeta{Deleted: bytes.Equal(pt, tombstonePlaintext)}}
		rec, err := decodeRecord(sr, bytes.Clone(pt))
		if err != nil {
			t.Fatalf("decode error on authentic plaintext: %v", err)
		}
		switch rec.Kind {
		case RecordUnsupported:
			if !bytes.Equal(rec.raw, pt) {
				t.Fatal("unsupported plaintext not kept exactly")
			}
		case RecordItem:
			enc1, err := encodeItem(rec.Item)
			if err != nil {
				t.Fatal(err)
			}
			again, err := decodePlaintext(enc1)
			if err != nil || again.kind != RecordItem {
				t.Fatalf("re-encoded item does not decode: %v\n%s", err, enc1)
			}
			enc2, _ := encodeItem(again.item)
			if !bytes.Equal(enc1, enc2) {
				t.Fatalf("encoding not stable:\n%s\n%s", enc1, enc2)
			}
			for _, m := range rec.Item.extra {
				if !bytes.Contains(enc1, m.value) || !bytes.Contains(enc1, m.rawKey) {
					t.Fatal("extra top-level key not kept")
				}
			}
			for _, fl := range rec.Item.Fields {
				if fl.IsUnknown() && !bytes.Contains(enc1, fl.raw) {
					t.Fatal("unknown field bytes not kept")
				}
				if fl.IsUnknown() && (fl.Value != "" || !fl.IsHidden()) {
					t.Fatal("unknown field exposed")
				}
			}
		case RecordFolder:
			enc := encodeFolder(rec.Folder)
			again, err := decodePlaintext(enc)
			if err != nil || again.kind != RecordFolder || !bytes.Equal(encodeFolder(again.folder), enc) {
				t.Fatalf("re-encoded folder not stable: %v\n%s", err, enc)
			}
		}
	})
}
