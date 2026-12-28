package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// vossken_import_restore_deleted: the deletedHere counts of a same-vault Merge,
// then restore (no password) / discard; the list is dropped by lock and by
// the next import.
func TestImportRestoreDeleted(t *testing.T) {
	h, sk, _ := createVault(t)
	pw := []byte("correct horse battery staple")
	var f struct {
		ID string `json:"id"`
	}
	json.Unmarshal(mustOK(t, func() (any, error) { return apiAddFolder(h, "developer", nil) }), &f)
	bp := filepath.Join(t.TempDir(), "b.vossken-backup")
	mustOK(t, func() (any, error) { return apiExport(h, bp) })
	merge := func() map[string]any {
		var r map[string]any
		json.Unmarshal(mustOK(t, func() (any, error) { return apiImport(h, bp, pw, []byte(sk), "merge") }), &r)
		return r
	}
	restore := func(action string) env {
		return decodeEnv(t, call(func() (any, error) { return apiImportRestoreDeleted(h, action) }))
	}

	if r := merge(); r["unchanged"] != 1.0 || r["deletedHere"].(map[string]any)["folders"] != 0.0 {
		t.Fatalf("first merge: %v", r)
	}
	mustOK(t, func() (any, error) { return apiDeleteFolder(h, f.ID) })

	// Discard forgets the list.
	if r := merge(); r["deletedHere"].(map[string]any)["folders"] != 1.0 || r["added"] != 0.0 {
		t.Fatalf("merge: %v", r)
	}
	if e := restore("discard"); !e.OK {
		t.Fatal(e.Error)
	}
	if e := restore("restore"); !e.OK || !jsonHas(e.Data, `"added":0`) {
		t.Fatalf("after discard: %s", e.Data)
	}

	// Lock drops it too.
	merge()
	mustOK(t, func() (any, error) { return apiLock(h) })
	mustOK(t, func() (any, error) { return apiUnlock(h, pw, []byte(sk)) })
	if e := restore("restore"); !e.OK || !jsonHas(e.Data, `"added":0`) {
		t.Fatalf("after lock: %s", e.Data)
	}

	// Restore brings the folder back, once.
	merge()
	if e := restore("restore"); !e.OK || !jsonHas(e.Data, `"added":1`) {
		t.Fatalf("restore: %s %+v", e.Data, e.Error)
	}
	if r := merge(); r["keptNewer"] != 1.0 {
		t.Fatalf("after restore: %v", r)
	}
	if e := restore("bogus"); e.OK || e.Error.Code != "INVALID_ARGUMENT" {
		t.Fatalf("bad action: %+v", e)
	}
	if e := decodeEnv(t, call(func() (any, error) { return apiImportRestoreDeleted(999999, "restore") })); e.OK || e.Error.Code != "INVALID_HANDLE" {
		t.Fatalf("bad handle: %+v", e)
	}
}

func jsonHas(b []byte, s string) bool { return json.Valid(b) && strings.Contains(string(b), s) }
