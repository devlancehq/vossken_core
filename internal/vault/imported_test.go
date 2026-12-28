package vault

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPrepareImportedItem(t *testing.T) {
	fixed := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	old := now
	now = func() time.Time { return fixed }
	t.Cleanup(func() { now = old })

	src := time.Date(2020, 1, 2, 3, 4, 5, 999, time.FixedZone("x", 3600))
	cases := map[string]struct {
		in   time.Time
		want string
	}{
		"source kept":   {src, "2020-01-02T02:04:05Z"},
		"zero → now":    {time.Time{}, "2026-12-12T10:00:00Z"},
		"before 1970":   {time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), "2026-12-12T10:00:00Z"},
		"far in future": {fixed.Add(48 * time.Hour), "2026-12-12T10:00:00Z"},
	}
	for name, c := range cases {
		it, err := PrepareImportedItem(Item{Name: "x", Fields: []Field{{Kind: FieldPassword, Value: "p"}}}, nil, c.in)
		if err != nil || it.CreatedAt != c.want {
			t.Errorf("%s: %q %v", name, it.CreatedAt, err)
		}
		if it.Fields[0].ID == "" || !it.Fields[0].Hidden {
			t.Errorf("%s: field not normalised", name)
		}
	}
	big := Item{Name: "x", Fields: []Field{{Kind: FieldNote, Value: strings.Repeat("n", MaxRecordPlaintext)}}}
	if _, err := PrepareImportedItem(big, nil, time.Time{}); !errors.Is(err, ErrRecordTooLarge) {
		t.Fatalf("too large: %v", err)
	}
	if _, err := PrepareImportedItem(Item{Fields: []Field{{Kind: "nope"}}}, nil, time.Time{}); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("bad kind: %v", err)
	}
}
