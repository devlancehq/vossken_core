package main

import (
	"encoding/json"
	"testing"
)

// Biometric unlock through the API (what libvossken's exports call).
func TestBiometricAPI(t *testing.T) {
	h, sk, _ := createVault(t)

	if e := decodeEnv(t, call(func() (any, error) {
		_, err := apiBiometricKey(h, []byte("wrong password!!"))
		return nil, err
	})); e.OK || e.Error.Code != "WRONG_PASSWORD" {
		t.Fatalf("wrong password: %+v", e)
	}
	mk, err := apiBiometricKey(h, []byte("correct horse battery staple"))
	if err != nil || len(mk) != 32 {
		t.Fatalf("key: %v (%d B)", err, len(mk))
	}
	id := addItem(t, h, `{"name":"Bank","folderId":null,"fields":[{"kind":"note","label":"N","value":"x"}]}`)
	mustOK(t, func() (any, error) { return apiLock(h) })

	var d struct{ Damaged []string }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiUnlockWithMasterKey(h, mk, []byte(sk)) }), &d)
	if d.Damaged == nil || len(d.Damaged) != 0 {
		t.Fatalf("damaged: %v", d.Damaged)
	}
	mustOK(t, func() (any, error) { return apiGetItem(h, id) })

	mustOK(t, func() (any, error) { return apiLock(h) })
	bad := append([]byte(nil), mk...)
	bad[31] ^= 0x80
	if e := decodeEnv(t, call(func() (any, error) { return apiUnlockWithMasterKey(h, bad, []byte(sk)) })); e.OK ||
		e.Error.Code != "WRONG_PASSWORD" {
		t.Fatalf("bad key: %+v", e)
	}
	if e := decodeEnv(t, call(func() (any, error) { return apiUnlockWithMasterKey(h, mk, []byte("V1-typo")) })); e.OK {
		t.Fatalf("bad Secret Key accepted: %+v", e)
	}
	if e := decodeEnv(t, call(func() (any, error) {
		_, err := apiBiometricKey(h, []byte("correct horse battery staple"))
		return nil, err
	})); e.OK ||
		e.Error.Code != "LOCKED" {
		t.Fatalf("locked: %+v", e)
	}
}
