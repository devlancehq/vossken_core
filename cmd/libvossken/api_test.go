package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type env struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *apiError       `json:"error"`
}

func decodeEnv(t *testing.T, b []byte) env {
	t.Helper()
	var e env
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatalf("bad envelope %s: %v", b, err)
	}
	return e
}

func createVault(t *testing.T) (int64, string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "v.vault")
	e := decodeEnv(t, call(func() (any, error) { return apiCreate(path, []byte("correct horse battery staple")) }))
	if !e.OK {
		t.Fatal(e.Error)
	}
	var d struct {
		Handle    int64  `json:"handle"`
		SecretKey string `json:"secretKey"`
	}
	json.Unmarshal(e.Data, &d)
	return d.Handle, d.SecretKey, path
}

// Long calls from one "isolate" while others lock, list and close: no
// races (run with -race), no panics, every result a valid envelope, and
// after close every call says INVALID_HANDLE.
func TestConcurrentCalls(t *testing.T) {
	h, sk, _ := createVault(t)
	pw := []byte("correct horse battery staple")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	worker := func(f func() []byte) {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				var e env
				if err := json.Unmarshal(f(), &e); err != nil {
					t.Errorf("bad envelope: %v", err)
					return
				}
			}
		})
	}
	worker(func() []byte { return call(func() (any, error) { return apiUnlock(h, pw, []byte(sk)) }) })
	worker(func() []byte { return call(func() (any, error) { return apiLock(h) }) })
	worker(func() []byte { return call(func() (any, error) { return apiStatus(h) }) })
	worker(func() []byte { return call(func() (any, error) { return apiListTree(h) }) })
	worker(func() []byte {
		return call(func() (any, error) { return apiAddFolder(h, "f"+time.Now().Format("150405.000000000"), nil) })
	})
	time.Sleep(1500 * time.Millisecond)
	if e := decodeEnv(t, call(func() (any, error) { return apiClose(h) })); !e.OK {
		t.Fatalf("close: %+v", e.Error)
	}
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
	for _, f := range []func() (any, error){
		func() (any, error) { return apiStatus(h) },
		func() (any, error) { return apiLock(h) },
		func() (any, error) { return apiUnlock(h, pw, []byte(sk)) },
	} {
		if e := decodeEnv(t, call(f)); e.OK || e.Error.Code != "INVALID_HANDLE" {
			t.Fatalf("after close: %+v", e)
		}
	}
}

// I/O and SQLite errors never reach the message (they can contain paths or
// input fragments): only the fixed text for the code.
func TestErrorMessagesAreFixed(t *testing.T) {
	secretDir := filepath.Join(t.TempDir(), "SECRET-DIR-NAME")
	cases := []func() (any, error){
		func() (any, error) { return apiOpen(filepath.Join(secretDir, "x.vault")) },
		func() (any, error) {
			return apiCreate(filepath.Join(secretDir, "x.vault"), []byte("long enough password"))
		},
		func() (any, error) {
			return apiRestore(filepath.Join(secretDir, "r"), filepath.Join(secretDir, "b"), []byte("pw"), []byte("V1-x"))
		},
	}
	for i, f := range cases {
		e := decodeEnv(t, call(f))
		if e.OK || strings.Contains(e.Error.Message, "SECRET") || strings.Contains(e.Error.Message, "/") {
			t.Errorf("case %d leaks: %+v", i, e.Error)
		}
		if want, ok := fixedMessages[e.Error.Code]; ok && e.Error.Code == "IO_ERROR" && e.Error.Message != want {
			t.Errorf("case %d: IO message %q", i, e.Error.Message)
		}
	}
	// A panic with a secret value.
	e := decodeEnv(t, call(func() (any, error) { panic("SECRET-PANIC") }))
	if e.OK || e.Error.Code != "INTERNAL" || e.Error.Message != panicMessage {
		t.Fatalf("panic: %+v", e.Error)
	}
}

// A kept value is bound to its field ID: an edit can never move a kept
// secret into another field, another kind, or a visible field. (The input
// has no way to name a source field: keep / keepParts always read the
// stored field with the SAME ID.)
func TestKeepIsBoundToFieldID(t *testing.T) {
	h, sk, _ := createVault(t)
	_ = sk
	add := `{"name":"x","folderId":null,"fields":[` +
		`{"id":"pw","kind":"password","label":"P","value":"KEPT-SECRET"},` +
		`{"id":"txt","kind":"text","label":"T","value":"public"},` +
		`{"id":"words","kind":"walletWords","label":"W","value":"WORDS-SECRET"},` +
		`{"id":"key","kind":"key","label":"K","key":{"value":"S0VZOQ==","encoding":"base64","fileName":"old.bin"}},` +
		`{"id":"key2","kind":"key","label":"K2","key":{"value":""}}]}`
	e := decodeEnv(t, call(func() (any, error) { return apiAddItem(h, []byte(add)) }))
	if !e.OK {
		t.Fatal(e.Error)
	}
	var d struct{ ID string }
	json.Unmarshal(e.Data, &d)
	update := func(fields string) env {
		return decodeEnv(t, call(func() (any, error) {
			return apiUpdateItem(h, d.ID, revOf(t, h, d.ID), []byte(`{"name":"x","folderId":null,"fields":[`+fields+`]}`))
		}))
	}
	reveal := func(field, part string) string {
		e := decodeEnv(t, call(func() (any, error) { return apiPart(h, d.ID, field, part, false) }))
		var v struct{ Value string }
		json.Unmarshal(e.Data, &v)
		return v.Value
	}
	refused := map[string]string{
		"keep under a new ID":        `{"id":"new","kind":"password","label":"P","keep":true}`,
		"keep into another kind":     `{"id":"pw","kind":"text","label":"P","keep":true}`,
		"keep into a visible kind":   `{"id":"pw","kind":"username","label":"P","keep":true}`,
		"keep plus a new value":      `{"id":"pw","kind":"password","label":"P","keep":true,"value":"x"}`,
		"same ID twice":              `{"id":"pw","kind":"password","label":"P","keep":true},{"id":"pw","kind":"password","label":"Q","keep":true}`,
		"keepParts under a new ID":   `{"id":"key3","kind":"key","label":"K3","key":{"value":""},"keepParts":["value"]}`,
		"unknown part in keepParts":  `{"id":"key","kind":"key","label":"K","key":{"value":""},"keepParts":["encoding"]}`,
		"wallet words into password": `{"id":"words","kind":"password","label":"W","keep":true}`,
		"keepParts on a string kind": `{"id":"pw","kind":"password","label":"P","keepParts":["value"]}`,
		"keep without an ID":         `{"kind":"password","label":"P","keep":true}`,
	}
	for name, f := range refused {
		if e := update(f); e.OK {
			t.Errorf("%s: accepted", name)
		}
		if reveal("pw", "value") != "KEPT-SECRET" {
			t.Fatalf("%s: stored secret changed", name)
		}
	}
	// Reordered, relabelled: the kept value stays with its own field ID.
	if e := update(`{"id":"txt","kind":"text","label":"T2","value":"changed"},{"id":"pw","kind":"password","label":"New label","keep":true},` +
		`{"id":"words","kind":"walletWords","label":"W2","keep":true},` +
		`{"id":"key2","kind":"key","label":"K2","key":{"value":"KEY2-SECRET"}},` +
		`{"id":"key","kind":"key","label":"K","key":{"value":"","fileName":"new.bin"},"keepParts":["value"]}`); !e.OK {
		t.Fatal(e.Error)
	}
	if reveal("pw", "value") != "KEPT-SECRET" || reveal("txt", "value") != "changed" ||
		reveal("words", "value") != "WORDS-SECRET" || reveal("key", "value") != "S0VZOQ==" ||
		reveal("key", "fileName") != "new.bin" || reveal("key2", "value") != "KEY2-SECRET" {
		t.Fatal("a kept value moved")
	}
	// The kept value keeps its encoding too.
	raw := mustOK(t, func() (any, error) { return apiGetItem(h, d.ID) })
	if !jsonHas(raw, `"info":{"encoding":"base64","size":4}`) {
		t.Fatalf("encoding not kept: %s", raw)
	}
}

// revOf reads an item's rev the way the app does (vossken_get_item).
func revOf(t *testing.T, h int64, id string) string {
	t.Helper()
	e := decodeEnv(t, call(func() (any, error) { return apiGetItem(h, id) }))
	if !e.OK {
		t.Fatal(e.Error)
	}
	var v struct{ Rev string }
	json.Unmarshal(e.Data, &v)
	if v.Rev == "" {
		t.Fatal("get_item returned no rev")
	}
	return v.Rev
}

// Lost update across processes: the app reads (rev), the AutoFill extension
// (a second handle on the same file) changes the item, then the app saves
// with keep / keepParts and the old rev → CONFLICT; the other edit and its
// secret stay intact. With the fresh rev, keep reads the CURRENT value.
func TestUpdateWithOldRevConflicts(t *testing.T) {
	h, sk, path := createVault(t)
	add := `{"name":"x","folderId":null,"fields":[` +
		`{"id":"pw","kind":"password","label":"P","value":"OLD-SECRET"},` +
		`{"id":"key","kind":"key","label":"K","key":{"value":"OLD-KEY","fileName":"old.pem"}}]}`
	e := decodeEnv(t, call(func() (any, error) { return apiAddItem(h, []byte(add)) }))
	var d struct{ ID string }
	json.Unmarshal(e.Data, &d)
	oldRev := revOf(t, h, d.ID)

	// The "extension": another handle on the same vault file.
	o := decodeEnv(t, call(func() (any, error) { return apiOpen(path) }))
	var oh struct{ Handle int64 }
	json.Unmarshal(o.Data, &oh)
	t.Cleanup(func() { apiClose(oh.Handle) })
	if e := decodeEnv(t, call(func() (any, error) {
		return apiUnlock(oh.Handle, []byte("correct horse battery staple"), []byte(sk))
	})); !e.OK {
		t.Fatal(e.Error)
	}
	other := `{"name":"changed by the extension","folderId":null,"fields":[` +
		`{"id":"pw","kind":"password","label":"P","value":"NEW-SECRET"},` +
		`{"id":"key","kind":"key","label":"K","key":{"value":"NEW-KEY","fileName":"new.pem"}}]}`
	if e := decodeEnv(t, call(func() (any, error) { return apiUpdateItem(oh.Handle, d.ID, revOf(t, oh.Handle, d.ID), []byte(other)) })); !e.OK {
		t.Fatal(e.Error)
	}

	mine := `{"name":"my edit","folderId":null,"fields":[` +
		`{"id":"pw","kind":"password","label":"P","keep":true},` +
		`{"id":"key","kind":"key","label":"My key","key":{"value":""},"keepParts":["value","fileName"]}]}`
	for name, f := range map[string]func() (any, error){
		"update keep/keepParts": func() (any, error) { return apiUpdateItem(h, d.ID, oldRev, []byte(mine)) },
		"delete":                func() (any, error) { return apiDeleteItem(h, d.ID, oldRev) },
		"move":                  func() (any, error) { return apiMove(h, d.ID, oldRev, nil) },
	} {
		if e := decodeEnv(t, call(f)); e.OK || e.Error.Code != "CONFLICT" {
			t.Errorf("%s with old rev: %+v", name, e.Error)
		}
	}
	reveal := func(field, part string) string {
		e := decodeEnv(t, call(func() (any, error) { return apiPart(h, d.ID, field, part, false) }))
		var v struct{ Value string }
		json.Unmarshal(e.Data, &v)
		return v.Value
	}
	if reveal("pw", "value") != "NEW-SECRET" || reveal("key", "value") != "NEW-KEY" {
		t.Fatal("the extension's edit was overwritten")
	}
	// Reload (fresh rev) and save again: keep / keepParts use the CURRENT values.
	if e := decodeEnv(t, call(func() (any, error) { return apiUpdateItem(h, d.ID, revOf(t, h, d.ID), []byte(mine)) })); !e.OK {
		t.Fatal(e.Error)
	}
	if reveal("pw", "value") != "NEW-SECRET" || reveal("key", "value") != "NEW-KEY" || reveal("key", "fileName") != "new.pem" {
		t.Fatal("kept values not from the current version")
	}
}
