package main

import (
	"encoding/json"
	"testing"
)

// The sync calls without a server: inputs, offline behaviour and the fixed messages. The
// flows against a real server are in e2e/ (make e2e).
func TestSyncCallsOffline(t *testing.T) {
	h, sk, _ := createVault(t)
	errCode := func(b []byte) string {
		t.Helper()
		e := decodeEnv(t, b)
		if e.OK {
			t.Fatalf("ok: %s", e.Data)
		}
		if e.Error.Message == "" || e.Error.Message == panicMessage {
			t.Fatalf("message %q for %s", e.Error.Message, e.Error.Code)
		}
		return string(e.Error.Code)
	}

	e := decodeEnv(t, call(func() (any, error) { return apiSyncStatus(h) }))
	var st struct {
		On          bool   `json:"on"`
		Origin      string `json:"origin"`
		Pending     int    `json:"pending"`
		LoginNeeded *bool  `json:"loginNeeded"`
	}
	if !e.OK || json.Unmarshal(e.Data, &st) != nil || st.On || st.Origin != "" || st.LoginNeeded == nil || *st.LoginNeeded {
		t.Fatalf("status: %s", e.Data)
	}
	if c := errCode(call(func() (any, error) { return apiSyncNow(h, nil) })); c != "SYNC_OFF" {
		t.Fatal(c)
	}
	if c := errCode(call(func() (any, error) { return apiSyncSetPin(h, "sha256/x") })); c != "SYNC_OFF" {
		t.Fatal(c)
	}
	for _, in := range [][2]string{
		{"http://example.test", "sha256/" + string(make([]byte, 0))},
		{"https://example.test", "nope"},
		{"https://user@example.test", "sha256/AAAA"},
	} {
		if c := errCode(call(func() (any, error) { return apiSyncCheckServer(in[0], in[1]) })); c != "INVALID_ARGUMENT" {
			t.Errorf("%v: %s", in, c)
		}
	}
	// Join: a Secret Key typo is reported before any network call.
	if c := errCode(call(func() (any, error) {
		return apiSyncJoin(t.TempDir()+"/j.vault", "https://example.test", "sha256/x", "ab", []byte("pw"), []byte("V1-typo"))
	})); c != "INVALID_ARGUMENT" {
		t.Fatal(c)
	}
	// Relogin while locked needs the Secret Key.
	decodeEnv(t, call(func() (any, error) { return apiLock(h) }))
	if c := errCode(call(func() (any, error) { return apiSyncRelogin(h, []byte("pw"), nil) })); c != "INVALID_ARGUMENT" {
		t.Fatal(c)
	}
	// Locked without the "login needed" flag: wrong password, no server involved
	// (sync is off here, so a network call could only fail with SYNC_OFF).
	if c := errCode(call(func() (any, error) { return apiSyncRelogin(h, []byte("pw"), []byte(sk)) })); c != "WRONG_PASSWORD" {
		t.Fatal(c)
	}
	// Device calls: sync off → SYNC_OFF; locked → LOCKED; ack works anywhere.
	if c := errCode(call(func() (any, error) { return apiSyncDevices(h, nil) })); c != "LOCKED" {
		t.Fatal(c)
	}
	if c := errCode(call(func() (any, error) { return apiSyncRejoin(h, []byte("pw")) })); c != "LOCKED" {
		t.Fatal(c)
	}
	if e := decodeEnv(t, call(func() (any, error) { return apiSyncAckDevices(h) })); !e.OK {
		t.Fatal(e.Error)
	}
	// Enable needs an unlocked vault.
	if c := errCode(call(func() (any, error) { return apiSyncEnable(h, "https://example.test", "sha256/x", "") })); c != "LOCKED" {
		t.Fatal(c)
	}
	// Offline password change still works (no server involved).
	if e := decodeEnv(t, call(func() (any, error) { return apiUnlock(h, []byte("correct horse battery staple"), []byte(sk)) })); !e.OK {
		t.Fatal(e.Error)
	}
	if e := decodeEnv(t, call(func() (any, error) { return apiChangePassword(h, []byte("another long password")) })); !e.OK {
		t.Fatal(e.Error)
	}
	for name, f := range map[string]func() (any, error){
		"devices": func() (any, error) { return apiSyncDevices(h, nil) },
		"revoke":  func() (any, error) { return apiSyncRevokeDevice(h, "0123456789abcdef0123456789abcdef", nil) },
		"rename":  func() (any, error) { return apiSyncRenameDevice(h, "Mac", "macos") },
		"rejoin":  func() (any, error) { return apiSyncRejoin(h, []byte("another long password")) },
		"remove":  func() (any, error) { return apiSyncRemoveDevice(h, "0123456789abcdef0123456789abcdef", "macos") },
		"signOut": func() (any, error) { return apiSyncSignOut(h) },
	} {
		if c := errCode(call(f)); c != "SYNC_OFF" {
			t.Errorf("%s: %s", name, c)
		}
	}
	var st2 struct {
		SignedOut  *bool `json:"signedOut"`
		NewDevices *int  `json:"newDevices"`
	}
	if e := decodeEnv(t, call(func() (any, error) { return apiSyncStatus(h) })); !e.OK ||
		json.Unmarshal(e.Data, &st2) != nil || st2.SignedOut == nil || *st2.SignedOut || st2.NewDevices == nil {
		t.Fatalf("status: %s", e.Data)
	}
	decodeEnv(t, call(func() (any, error) { return apiClose(h) }))
	if _, ok := sessions.Load(h); ok {
		t.Fatal("session kept after close")
	}
}

func TestSyncFixedMessages(t *testing.T) {
	for _, c := range []string{"SERVER_IDENTITY_CHANGED", "NETWORK", "SERVER_UNSUPPORTED", "SERVER_ERROR",
		"SIGN_UP_NOT_ALLOWED", "QUOTA_EXCEEDED", "TOO_MANY_REQUESTS", "LOGIN_NEEDED", "SYNC_OFF", "SIGNED_OUT"} {
		found := false
		for code, msg := range fixedMessages {
			if string(code) == c && msg != "" {
				found = true
			}
		}
		if !found {
			t.Errorf("no fixed message for %s", c)
		}
	}
}

// vossken_version reports the file format this build writes and, without a release tag, "dev".
func TestVersion(t *testing.T) {
	e := decodeEnv(t, call(apiVersion))
	var v struct {
		Version string `json:"version"`
		ABI     int    `json:"abi"`
		Format  int    `json:"format"`
	}
	if !e.OK || json.Unmarshal(e.Data, &v) != nil || v.Version != "dev" || v.ABI != ABIVersion || v.Format != 1 {
		t.Fatalf("version: %s", e.Data)
	}
}
