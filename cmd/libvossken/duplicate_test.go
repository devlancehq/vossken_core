package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustOK(t *testing.T, f func() (any, error)) json.RawMessage {
	t.Helper()
	e := decodeEnv(t, call(f))
	if !e.OK {
		t.Fatalf("call failed: %+v", e.Error)
	}
	return e.Data
}

func addItem(t *testing.T, h int64, item string) string {
	t.Helper()
	var d struct{ ID string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiAddItem(h, []byte(item)) }), &d)
	return d.ID
}

const secretItem = `{"name":"Bank","folderId":null,"fields":[` +
	`{"id":"f-user","kind":"username","label":"User","value":"sam"},` +
	`{"id":"f-pw","kind":"password","label":"PW","value":"PW-SECRET-77"},` +
	`{"id":"f-key","kind":"key","label":"Key","key":{"value":"KEY-SECRET-77","fileName":"id_ed25519"}}]}`

func TestDuplicateItemAPI(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, secretItem)

	raw := mustOK(t, func() (any, error) { return apiDuplicateItem(h, id, "Bank (Kopie)") })
	// The result carries only the new ID and counts — never a value.
	for _, s := range []string{"PW-SECRET", "KEY-SECRET"} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("duplicate result leaks %q: %s", s, raw)
		}
	}
	var d struct {
		ID              string `json:"id"`
		SkippedPasskeys *int   `json:"skippedPasskeys"`
		SkippedUnknown  *int   `json:"skippedUnknown"`
	}
	json.Unmarshal(raw, &d)
	if len(d.ID) != 32 || d.ID == id || d.SkippedPasskeys == nil || *d.SkippedPasskeys != 0 || *d.SkippedUnknown != 0 {
		t.Fatalf("duplicate result: %s", raw)
	}
	var view itemView
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, d.ID) }), &view)
	if view.Name != "Bank (Kopie)" || len(view.Fields) != 3 || view.ConflictOf != "" {
		t.Fatalf("copy view: %+v", view)
	}
	for _, f := range view.Fields {
		if len(f.ID) != 32 || strings.HasPrefix(f.ID, "f-") {
			t.Fatalf("field ID not renewed: %q", f.ID)
		}
	}
	// The secret was copied inside the core: reveal on the copy gives it.
	var rv struct{ Value string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiPart(h, d.ID, view.Fields[1].ID, "value", false) }), &rv)
	if rv.Value != "PW-SECRET-77" {
		t.Fatal("password not copied")
	}

	// Refusals: folder, deleted, missing, empty ID, locked.
	var fd struct{ ID string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiAddFolder(h, "F", nil) }), &fd)
	gone := addItem(t, h, `{"name":"gone","folderId":null,"fields":[]}`)
	mustOK(t, func() (any, error) { return apiDeleteItem(h, gone, revOf(t, h, gone)) })
	for name, tc := range map[string]struct{ id, code string }{
		"folder":  {fd.ID, "INVALID_ARGUMENT"},
		"deleted": {gone, "NOT_FOUND"},
		"missing": {strings.Repeat("e", 32), "NOT_FOUND"},
		"empty":   {"", "NOT_FOUND"},
	} {
		e := decodeEnv(t, call(func() (any, error) { return apiDuplicateItem(h, tc.id, "copy") }))
		if e.OK || string(e.Error.Code) != tc.code {
			t.Errorf("%s: %+v", name, e)
		}
	}
	for _, name := range []string{"", "   "} {
		e := decodeEnv(t, call(func() (any, error) { return apiDuplicateItem(h, id, name) }))
		if e.OK || e.Error.Code != "INVALID_ARGUMENT" {
			t.Errorf("name %q: %+v", name, e)
		}
	}
	mustOK(t, func() (any, error) { return apiLock(h) })
	if e := decodeEnv(t, call(func() (any, error) { return apiDuplicateItem(h, id, "copy") })); e.OK || e.Error.Code != "LOCKED" {
		t.Fatalf("locked: %+v", e)
	}
}

// removeReadOnly: refused on add, refused for editable fields; the error
// never echoes values from the input.
func TestRemoveReadOnlyInput(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, secretItem)
	cases := map[string]func() (any, error){
		"on add": func() (any, error) {
			return apiAddItem(h, []byte(`{"name":"x","folderId":null,"fields":[],"removeReadOnly":["p1"]}`))
		},
		"editable field": func() (any, error) {
			return apiUpdateItem(h, id, revOf(t, h, id), []byte(`{"name":"x","folderId":null,"fields":[`+
				`{"id":"f-pw","kind":"password","label":"PW","value":"NEW-SECRET-88"}],"removeReadOnly":["f-user"]}`))
		},
		"unknown ID": func() (any, error) {
			return apiUpdateItem(h, id, revOf(t, h, id), []byte(`{"name":"x","folderId":null,"fields":[],"removeReadOnly":["nope"]}`))
		},
		"not a list": func() (any, error) {
			return apiUpdateItem(h, id, revOf(t, h, id), []byte(`{"name":"x","folderId":null,"fields":[],"removeReadOnly":"NEW-SECRET-88"}`))
		},
		"passkey kind sent": func() (any, error) {
			return apiUpdateItem(h, id, revOf(t, h, id), []byte(`{"name":"x","folderId":null,"fields":[`+
				`{"kind":"passkey","label":"P","value":"NEW-SECRET-88"}]}`))
		},
	}
	for name, f := range cases {
		e := decodeEnv(t, call(f))
		if e.OK || e.Error.Code != "INVALID_ARGUMENT" || strings.Contains(e.Error.Message, "SECRET") {
			t.Errorf("%s: %+v", name, e)
		}
	}
	// Nothing changed.
	var rv struct{ Value string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiPart(h, id, "f-pw", "value", false) }), &rv)
	if rv.Value != "PW-SECRET-77" {
		t.Fatal("a refused update changed the item")
	}
}

// List and search rows carry createdAt / modifiedAt (fixed width, UTC);
// an edit moves modifiedAt, never createdAt; rows still hold no secret.
func TestSummaryTimestampsAPI(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, secretItem)
	type row struct {
		ID         string  `json:"id"`
		CreatedAt  *string `json:"createdAt"`
		ModifiedAt *string `json:"modifiedAt"`
	}
	rowsOf := func(raw json.RawMessage) []row {
		var d struct{ Items []row }
		json.Unmarshal(raw, &d)
		return d.Items
	}
	listRaw := mustOK(t, func() (any, error) { return apiListItems(h, nil) })
	searchRaw := mustOK(t, func() (any, error) { return apiSearch(h, []byte("bank")) })
	for name, raw := range map[string]json.RawMessage{"list": listRaw, "search": searchRaw} {
		rows := rowsOf(raw)
		if len(rows) != 1 || rows[0].CreatedAt == nil || rows[0].ModifiedAt == nil {
			t.Fatalf("%s: %s", name, raw)
		}
		for _, ts := range []string{*rows[0].CreatedAt, *rows[0].ModifiedAt} {
			if len(ts) != len("2026-11-30T09:15:02.123456789Z") || !strings.HasSuffix(ts, "Z") {
				t.Errorf("%s: timestamp %q not fixed-width UTC", name, ts)
			}
		}
		for _, s := range []string{"PW-SECRET", "KEY-SECRET"} {
			if strings.Contains(string(raw), s) {
				t.Errorf("%s leaks %q", name, s)
			}
		}
	}
	before := rowsOf(listRaw)[0]
	mustOK(t, func() (any, error) {
		return apiUpdateItem(h, id, revOf(t, h, id), []byte(`{"name":"Bank 2","folderId":null,"fields":[]}`))
	})
	after := rowsOf(mustOK(t, func() (any, error) { return apiListItems(h, nil) }))[0]
	if *after.CreatedAt != *before.CreatedAt {
		t.Fatal("createdAt changed by an edit")
	}
	if *after.ModifiedAt <= *before.ModifiedAt {
		t.Fatalf("modifiedAt did not move forward: %s → %s", *before.ModifiedAt, *after.ModifiedAt)
	}
}

// Search rows name the field that matched, and never a hidden value.
func TestSearchMatchAPI(t *testing.T) {
	h, _, _ := createVault(t)
	mustOK(t, func() (any, error) {
		return apiAddItem(h, []byte(`{"name":"Bank","folderId":null,"fields":[`+
			`{"kind":"note","label":"Notes","value":"Branch: Utrecht"},`+
			`{"kind":"password","label":"Online","value":"PW-SECRET"}]}`))
	})
	for query, want := range map[string]string{
		"bank":    `null`,
		"utrecht": `{"label":"Notes","text":"Branch: Utrecht","hidden":false}`,
		"online":  `{"label":"Online","text":null,"hidden":true}`,
	} {
		raw := mustOK(t, func() (any, error) { return apiSearch(h, []byte(query)) })
		var d struct {
			Items []struct {
				Name  string
				Match json.RawMessage
			}
		}
		json.Unmarshal(raw, &d)
		if len(d.Items) != 1 || d.Items[0].Name != "Bank" || string(d.Items[0].Match) != want {
			t.Errorf("%s: %s, want match %s", query, raw, want)
		}
		if strings.Contains(string(raw), "PW-SECRET") {
			t.Errorf("%s leaks the password", query)
		}
	}
}

// List rows, search rows and the item view carry the automatic icon (field kinds only); it
// follows an edit.
func TestItemIconAPI(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, secretItem) // username + password + key → key
	iconOf := func(raw json.RawMessage) string {
		var d struct {
			Icon  string
			Items []struct{ Icon *string }
		}
		json.Unmarshal(raw, &d)
		if len(d.Items) == 1 && d.Items[0].Icon != nil {
			return *d.Items[0].Icon
		}
		return d.Icon
	}
	for name, f := range map[string]func() (any, error){
		"list":   func() (any, error) { return apiListItems(h, nil) },
		"search": func() (any, error) { return apiSearch(h, []byte("bank")) },
		"item":   func() (any, error) { return apiGetItem(h, id) },
	} {
		if got := iconOf(mustOK(t, f)); got != "key" {
			t.Errorf("%s: icon %q, want key", name, got)
		}
	}
	mustOK(t, func() (any, error) {
		return apiUpdateItem(h, id, revOf(t, h, id),
			[]byte(`{"name":"Bank","folderId":null,"fields":[{"id":"n","kind":"note","label":"N","value":"x"}]}`))
	})
	if got := iconOf(mustOK(t, func() (any, error) { return apiListItems(h, nil) })); got != "note" {
		t.Fatalf("after edit: %q", got)
	}
}
