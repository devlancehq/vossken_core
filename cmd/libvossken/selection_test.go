package main

import (
	"encoding/json"
	"strings"
	"testing"
)

//	multi-select: vossken_move_records / vossken_delete_preview /
//
// vossken_delete_records through the API layer (the C round trip is in
// testdata/abi_test.c).
func TestMultiSelectAPI(t *testing.T) {
	h, _, _ := createVault(t)
	folder := func(name string, parent *string) string {
		var d struct{ ID string }
		json.Unmarshal(mustOK(t, func() (any, error) { return apiAddFolder(h, name, parent) }), &d)
		return d.ID
	}
	staging := folder("Staging", nil)
	work := folder("Work", nil)
	inside := addItem(t, h, `{"name":"In staging","folderId":"`+staging+`","fields":[`+
		`{"id":"p","kind":"password","label":"PW","value":"PW-SECRET-77"}]}`)
	bank := addItem(t, h, secretItem)
	ids := func(xs ...string) string { b, _ := json.Marshal(xs); return string(b) }

	// Preview: counts + the selected folder's name, never a value.
	raw := mustOK(t, func() (any, error) { return apiDeletePreview(h, ids(staging, inside, bank)) })
	var p struct {
		Folders, Subfolders, Items, ItemsInside int
		FolderNames                             []string
	}
	json.Unmarshal(raw, &p)
	if p.Folders != 1 || p.Subfolders != 0 || p.Items != 2 || p.ItemsInside != 1 || len(p.FolderNames) != 1 || p.FolderNames[0] != "Staging" {
		t.Fatalf("preview: %s", raw)
	}
	for _, s := range []string{"PW-SECRET", "KEY-SECRET", "In staging", "Bank", `"sam"`} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("preview leaks %q: %s", s, raw)
		}
	}

	// Move: only counts come back; the item moved.
	raw = mustOK(t, func() (any, error) { return apiMoveRecords(h, ids(bank, staging), &work) })
	if string(raw) != `{"folders":1,"items":1}` {
		t.Fatalf("move: %s", raw)
	}
	var view itemView
	json.Unmarshal(mustOK(t, func() (any, error) { return apiGetItem(h, bank) }), &view)
	if view.FolderID == nil || *view.FolderID != work {
		t.Fatalf("bank not in Work: %+v", view.FolderID)
	}

	// Refusals: bad JSON, unknown ID, cycle, locked — each with nothing written.
	for name, tc := range map[string]struct {
		call func() (any, error)
		code string
	}{
		"not an array":    {func() (any, error) { return apiDeleteRecords(h, `{"ids":[]}`) }, "INVALID_ARGUMENT"},
		"null":            {func() (any, error) { return apiDeleteRecords(h, `null`) }, "INVALID_ARGUMENT"},
		"trailing data":   {func() (any, error) { return apiDeleteRecords(h, ids(bank)+`[]`) }, "INVALID_ARGUMENT"},
		"numbers":         {func() (any, error) { return apiDeleteRecords(h, `[1]`) }, "INVALID_ARGUMENT"},
		"empty":           {func() (any, error) { return apiDeleteRecords(h, `[]`) }, "INVALID_ARGUMENT"},
		"bad id":          {func() (any, error) { return apiDeletePreview(h, `["../x"]`) }, "INVALID_ARGUMENT"},
		"duplicate":       {func() (any, error) { return apiDeleteRecords(h, ids(bank, bank)) }, "INVALID_ARGUMENT"},
		"unknown":         {func() (any, error) { return apiDeleteRecords(h, ids(bank, strings.Repeat("e", 32))) }, "NOT_FOUND"},
		"into a child":    {func() (any, error) { return apiMoveRecords(h, ids(work), &staging) }, "INVALID_ARGUMENT"},
		"into own folder": {func() (any, error) { return apiMoveRecords(h, ids(staging), &staging) }, "INVALID_ARGUMENT"},
		"target missing":  {func() (any, error) { s := strings.Repeat("e", 32); return apiMoveRecords(h, ids(bank), &s) }, "NOT_FOUND"},
	} {
		e := decodeEnv(t, call(tc.call))
		if e.OK || string(e.Error.Code) != tc.code {
			t.Errorf("%s: %+v", name, e)
		}
	}

	// Delete: same counts as the preview made just before it.
	sel := ids(work)
	var pv, dv json.RawMessage
	pv = mustOK(t, func() (any, error) { return apiDeletePreview(h, sel) })
	dv = mustOK(t, func() (any, error) { return apiDeleteRecords(h, sel) })
	if string(pv) != string(dv) || !strings.Contains(string(dv), `"folderNames":["Work"]`) {
		t.Fatalf("preview %s vs delete %s", pv, dv)
	}
	e := decodeEnv(t, call(func() (any, error) { return apiGetItem(h, bank) }))
	if e.OK {
		t.Fatal("bank still readable after its folder was deleted")
	}

	mustOK(t, func() (any, error) { return apiLock(h) })
	if e := decodeEnv(t, call(func() (any, error) { return apiDeletePreview(h, ids(inside)) })); e.OK || e.Error.Code != "LOCKED" {
		t.Fatalf("locked: %+v", e)
	}
}
