package vault

import (
	"strings"
	"testing"
)

const (
	devA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	devB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func TestConflictInfoRoundTrip(t *testing.T) {
	valid := `{"kept":{"device":"` + devA + `","at":"2026-11-23T14:02:00Z"},"other":{"device":"` + devB + `","at":"2026-11-23T14:01:00.5Z"}}`
	record := func(info string) string {
		return `{"schema":1,"kind":"item","name":"x","folderId":null,"createdAt":"2026-11-25T10:00:00Z","conflictOf":"` +
			devA + `","conflict":` + info + `,"fields":[],"later":1}`
	}
	d, err := decodePlaintext([]byte(record(valid)))
	if err != nil || d.item.Conflict == nil || d.item.Conflict.Kept.Device != devA || d.item.Conflict.Other.At != "2026-11-23T14:01:00.5Z" {
		t.Fatalf("decode: %+v %v", d.item, err)
	}
	if pt, _ := encodeItem(d.item); string(pt) != record(valid) {
		t.Fatalf("encode: %s", pt)
	}

	// Details from a newer version are kept, and never written twice.
	for _, info := range []string{
		`null`, `{}`, `7`, strings.Replace(valid, `"at"`, `"when"`, 1), strings.Replace(valid, devA, "x", 1),
		strings.Replace(valid, "14:02:00Z", "soon", 1), strings.TrimSuffix(valid, "}") + `,"more":1}`,
	} {
		d, err := decodePlaintext([]byte(record(info)))
		if err != nil || d.item.Conflict != nil {
			t.Fatalf("%s: %+v %v", info, d.item, err)
		}
		if pt, _ := encodeItem(d.item); !strings.Contains(string(pt), `"conflict":`+info) {
			t.Fatalf("lost %s: %s", info, pt)
		}
		d.item.setConflict(devB, &ConflictInfo{Kept: ConflictVersion{devA, "2026-11-23T14:02:00Z"}, Other: ConflictVersion{devB, "2026-11-23T14:02:00Z"}})
		pt, _ := encodeItem(d.item)
		if strings.Count(string(pt), `"conflict":`) != 1 {
			t.Fatalf("written twice: %s", pt)
		}
		if again, err := decodePlaintext(pt); err != nil || again.item.Conflict == nil {
			t.Fatalf("not readable again: %s", pt)
		}
	}
}

func TestConflictCompare(t *testing.T) {
	work := devA
	c := Conflict{
		Item: &Record{Kind: RecordItem, Item: &Item{Name: "GitHub", Fields: []Field{
			{ID: "u", Kind: FieldUsername, Value: "alice"},
			{ID: "p", Kind: FieldPassword, Value: "new", Hidden: true},
			{ID: "gone", Kind: FieldText, Value: "x"},
			{raw: []byte(`{"kind":"later","n":1}`)},
		}}},
		Copy: &Record{Kind: RecordItem, Item: &Item{Name: "GitHub" + ConflictSuffix, FolderID: &work, Fields: []Field{
			{ID: "p", Kind: FieldPassword, Value: "old", Hidden: true},
			{ID: "u", Kind: FieldUsername, Value: "alice"},
			{raw: []byte(`{"kind":"later","n":1}`)},
			{ID: "added", Kind: FieldText, Value: "y"},
		}}},
	}
	d := c.Compare()
	want := []FieldPair{{0, 1, true}, {1, 0, false}, {2, -1, false}, {3, 2, true}, {-1, 3, false}}
	if !d.NameSame || d.FolderSame || len(d.Fields) != len(want) {
		t.Fatalf("%+v", d)
	}
	for i := range want {
		if d.Fields[i] != want[i] {
			t.Fatalf("row %d: %+v, want %+v", i, d.Fields[i], want[i])
		}
	}
}
