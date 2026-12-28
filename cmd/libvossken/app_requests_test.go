package main

import (
	"encoding/base32"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTOTPPreview(t *testing.T) {
	key := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for _, in := range []string{key, "otpauth://totp/X:a?secret=" + key} {
		e := decodeEnv(t, call(func() (any, error) { return apiTOTPPreview([]byte(in)) }))
		var d struct {
			Code      string `json:"code"`
			Remaining int    `json:"remaining"`
		}
		if !e.OK || json.Unmarshal(e.Data, &d) != nil || len(d.Code) != 6 || d.Remaining < 1 || d.Remaining > 30 {
			t.Fatalf("%q: %s", in, e.Data)
		}
	}
	e := decodeEnv(t, call(func() (any, error) { return apiTOTPPreview([]byte("not base32 !")) }))
	if e.OK || e.Error.Code != "INVALID_ARGUMENT" {
		t.Fatalf("bad key: %+v", e)
	}
}

func TestBackupInfoAndImportProgress(t *testing.T) {
	h, sk, _ := createVault(t)
	bp := filepath.Join(t.TempDir(), "b.vossken-backup")
	if e := decodeEnv(t, call(func() (any, error) { return apiExport(h, bp) })); !e.OK {
		t.Fatal(e.Error)
	}

	e := decodeEnv(t, call(func() (any, error) { return apiBackupInfo(h, bp) }))
	var info struct {
		ExportedAt string `json:"exportedAt"`
		SameVault  bool   `json:"sameVault"`
		Bytes      int64  `json:"bytes"`
	}
	if !e.OK || json.Unmarshal(e.Data, &info) != nil || !info.SameVault || info.Bytes == 0 || info.ExportedAt == "" {
		t.Fatalf("info: %s %+v", e.Data, e.Error)
	}
	other, _, _ := createVault(t)
	e = decodeEnv(t, call(func() (any, error) { return apiBackupInfo(other, bp) }))
	if json.Unmarshal(e.Data, &info) != nil || info.SameVault {
		t.Fatalf("other vault: %s", e.Data)
	}
	e = decodeEnv(t, call(func() (any, error) { return apiBackupInfo(0, bp) }))
	if !e.OK || json.Unmarshal(e.Data, &info) != nil || info.SameVault || info.Bytes == 0 || info.ExportedAt == "" {
		t.Fatalf("no vault: %s %+v", e.Data, e.Error)
	}
	notBackup := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notBackup, []byte("notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	e = decodeEnv(t, call(func() (any, error) { return apiBackupInfo(0, notBackup) }))
	if e.OK || e.Error.Code != "INVALID_ARGUMENT" {
		t.Fatalf("not a backup: %+v", e)
	}

	idle := decodeEnv(t, call(func() (any, error) { return apiImportProgress(h) }))
	if string(idle.Data) != `{"active":false,"done":0,"phase":"idle","total":0}` {
		t.Fatalf("idle: %s", idle.Data)
	}

	// Poll from another goroutine while the import runs (Argon2id takes long enough).
	seen := map[string]bool{}
	stop := make(chan struct{})
	polled := make(chan struct{})
	go func() {
		defer close(polled)
		for {
			select {
			case <-stop:
				return
			default:
			}
			var p struct {
				Active bool   `json:"active"`
				Phase  string `json:"phase"`
			}
			pe := decodeEnv(t, call(func() (any, error) { return apiImportProgress(h) }))
			if json.Unmarshal(pe.Data, &p) == nil && p.Active {
				seen[p.Phase] = true
			}
			time.Sleep(time.Millisecond)
		}
	}()
	pw := []byte("correct horse battery staple")
	ie := decodeEnv(t, call(func() (any, error) { return apiImport(h, bp, pw, []byte(sk), "merge") }))
	close(stop)
	<-polled
	if !ie.OK {
		t.Fatal(ie.Error)
	}
	if !seen["opening"] {
		t.Fatalf("progress never seen while opening: %v", seen)
	}
	after := decodeEnv(t, call(func() (any, error) { return apiImportProgress(h) }))
	if string(after.Data) != string(idle.Data) {
		t.Fatalf("after: %s", after.Data)
	}

	bad := decodeEnv(t, call(func() (any, error) { return apiImportProgress(999999) }))
	if bad.OK || bad.Error.Code != "INVALID_HANDLE" {
		t.Fatalf("bad handle: %+v", bad)
	}
}
