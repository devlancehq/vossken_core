package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// an Android app link comes in as a NEW field, is read-only from then on (kept
// through updates, removable with removeReadOnly), shows "confirmed" and is duplicated.
func TestAndroidAppField(t *testing.T) {
	h, _, _ := createVault(t)
	cert := strings.Repeat("ab", 32)
	id := addItem(t, h, `{"name":"Mail","folderId":null,"fields":[`+
		`{"id":"u","kind":"username","label":"Username","value":"alice"},`+
		`{"id":"a1","kind":"androidApp","label":"Android app","androidApp":{"package":"com.example.mail","sha256":["`+cert+`"]}},`+
		`{"id":"a2","kind":"androidApp","label":"Android app","androidApp":{"package":"com.example.cal"}}]}`)
	var view itemView
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, id) }), &view)
	if len(view.Fields) != 3 {
		t.Fatalf("%+v", view.Fields)
	}
	a1, a2 := view.Fields[1], view.Fields[2]
	if !a1.ReadOnly || a1.Unknown || a1.Summary != "Android app · com.example.mail" || a1.Info["confirmed"] != true ||
		a1.Parts["package"].Value == nil || *a1.Parts["package"].Value != "com.example.mail" {
		t.Fatalf("a1 %+v", a1)
	}
	if a2.Info["confirmed"] != false {
		t.Fatalf("a2 %+v", a2)
	}

	// Editing the item keeps both links in place; sending a link's ID is refused.
	rev := revOf(t, h, id)
	edit := `{"name":"Mail 2","folderId":null,"fields":[{"id":"u","kind":"username","label":"Username","value":"bob"}]}`
	mustOK(t, func() (any, error) { return apiUpdateItem(h, id, rev, []byte(edit)) })
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, id) }), &view)
	if len(view.Fields) != 3 || view.Fields[1].ID != "a1" || view.Fields[2].ID != "a2" {
		t.Fatalf("links not kept %+v", view.Fields)
	}
	bad := `{"name":"Mail","folderId":null,"fields":[{"id":"a1","kind":"androidApp","label":"X","androidApp":{"package":"com.evil.app","sha256":[]}}]}`
	if e := decodeEnv(t, call(func() (any, error) { return apiUpdateItem(h, id, revOf(t, h, id), []byte(bad)) })); e.OK {
		t.Fatal("a stored link was replaced")
	}
	// Removed with removeReadOnly.
	rm := `{"name":"Mail","folderId":null,"fields":[{"id":"u","kind":"username","label":"Username","value":"bob"}],"removeReadOnly":["a2"]}`
	mustOK(t, func() (any, error) { return apiUpdateItem(h, id, revOf(t, h, id), []byte(rm)) })
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, id) }), &view)
	if len(view.Fields) != 2 || view.Fields[1].ID != "a1" {
		t.Fatalf("remove %+v", view.Fields)
	}
	// Duplicated as a new link.
	var d struct{ ID string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiDuplicateItem(h, id, "Copy") }), &d)
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, d.ID) }), &view)
	if len(view.Fields) != 2 || view.Fields[1].Kind != "androidApp" || view.Fields[1].ID == "a1" {
		t.Fatalf("duplicate %+v", view.Fields)
	}

	// Malformed links are refused.
	for _, f := range []string{
		`{"kind":"androidApp","label":"A","androidApp":{"package":"nodots"}}`,
		`{"kind":"androidApp","label":"A","androidApp":{"package":"com.x.y","sha256":["AB"]}}`,
		`{"kind":"androidApp","label":"A","androidApp":{"package":"com.x.y","sha256":["` + strings.Repeat("AB", 32) + `"]}}`,
		`{"kind":"androidApp","label":"A","androidApp":{"package":"com.x.y","sha256":["` + cert + `","` + cert + `"]}}`,
		`{"kind":"androidApp","label":"A","value":"com.x.y"}`,
	} {
		item := `{"name":"Bad","folderId":null,"fields":[` + f + `]}`
		if e := decodeEnv(t, call(func() (any, error) { return apiAddItem(h, []byte(item)) })); e.OK {
			t.Errorf("accepted %s", f)
		}
	}
}
