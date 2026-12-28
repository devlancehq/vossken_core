package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// get-item marks parts with no value as "empty", hidden or not, and
// never lets a hidden value out with it.
func TestGetItemMarksEmptyParts(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, `{"name":"Server","folderId":null,"fields":[`+
		`{"id":"k1","kind":"key","label":"API key","key":{"value":"KEY-SECRET-1"}},`+
		`{"id":"k2","kind":"key","label":"Private key","key":{"value":"KEY-SECRET-2","fileName":"id_ed25519"}},`+
		`{"id":"w1","kind":"walletWords","label":"Wallet words","value":"WORD-SECRET two  three"},`+
		`{"id":"w2","kind":"walletWords","label":"Wallet words","value":" "}]}`)
	raw := mustOK(t, func() (any, error) { return apiGetItem(h, id) })
	for _, s := range []string{"KEY-SECRET", "WORD-SECRET", "three"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("get-item leaks %q: %s", s, raw)
		}
	}
	var view itemView
	json.Unmarshal(raw, &view)
	empty := func(field, part string) bool {
		for _, f := range view.Fields {
			if f.ID == field {
				p, ok := f.Parts[part]
				if !ok {
					t.Fatalf("%s.%s not listed", field, part)
				}
				return p.Empty
			}
		}
		t.Fatalf("no field %s", field)
		return false
	}
	for _, c := range []struct {
		field, part string
		want        bool
	}{
		{"k1", "fileName", true}, {"k1", "value", false}, {"k2", "fileName", false},
		{"w1", "value", false}, {"w2", "value", true},
	} {
		if got := empty(c.field, c.part); got != c.want {
			t.Errorf("%s.%s empty = %v, want %v", c.field, c.part, got, c.want)
		}
	}
	// What the app shows without revealing anything.
	for _, want := range []string{`"info":{"encoding":"text","size":12}`, `"info":{"words":3}`, `"info":{"words":0}`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("get-item lacks %s: %s", want, raw)
		}
	}
	// Omitted when false (additive to ABI 1).
	if strings.Count(string(raw), `"empty":false`) != 0 {
		t.Fatalf("empty:false written: %s", raw)
	}
}
