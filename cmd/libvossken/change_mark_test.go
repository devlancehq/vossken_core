package main

import (
	"encoding/json"
	"testing"
)

// vossken_status' changeMark moves when another connection (the
// AutoFill / passkey sheet's handle) writes to the file, not for the
// handle's own writes, and is readable while locked.
func TestStatusChangeMark(t *testing.T) {
	app, sk, path := createVault(t)
	sheetHandle := struct {
		Handle int64 `json:"handle"`
	}{}
	json.Unmarshal(mustOK(t, func() (any, error) { return apiOpen(path) }), &sheetHandle)
	sheet := sheetHandle.Handle
	mustOK(t, func() (any, error) { return apiUnlock(sheet, []byte("correct horse battery staple"), []byte(sk)) })

	mark := func(h int64) int64 {
		t.Helper()
		var st struct {
			ChangeMark *int64 `json:"changeMark"`
		}
		json.Unmarshal(mustOK(t, func() (any, error) { return apiStatus(h) }), &st)
		if st.ChangeMark == nil {
			t.Fatal("status has no changeMark")
		}
		return *st.ChangeMark
	}

	m0 := mark(app)
	addItem(t, app, `{"name":"Own","folderId":null,"fields":[]}`)
	if m := mark(app); m != m0 {
		t.Fatalf("own write moved the mark: %d → %d", m0, m)
	}
	addItem(t, sheet, `{"name":"From the sheet","folderId":null,"fields":[]}`)
	m1 := mark(app)
	if m1 == m0 {
		t.Fatal("a write by another handle did not move the mark")
	}
	if m := mark(app); m != m1 {
		t.Fatalf("mark moved without a write: %d → %d", m1, m)
	}

	mustOK(t, func() (any, error) { return apiLock(app) })
	addItem(t, sheet, `{"name":"While locked","folderId":null,"fields":[]}`)
	if m := mark(app); m == m1 {
		t.Fatal("locked handle missed a write by another handle")
	}
}
