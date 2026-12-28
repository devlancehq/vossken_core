package vault

import (
	"bytes"
	"errors"
	"testing"
)

func TestBiometricKeyRoundTrip(t *testing.T) {
	v, sk := mustCreate(t)
	want := accountKeyOf(v)

	if _, err := v.BiometricKey([]byte("wrong password!!")); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong password: %v", err)
	}
	mk, err := v.BiometricKey(pw1)
	if err != nil {
		t.Fatal(err)
	}
	if len(mk) != 32 {
		t.Fatalf("key size %d", len(mk))
	}
	v.Lock()
	if _, err := v.BiometricKey(pw1); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked: %v", err)
	}
	if err := v.UnlockWithMasterKey(mk, sk); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(accountKeyOf(v), want) {
		t.Fatal("different account key")
	}
	if err := v.UnlockWithMasterKey(mk, sk); !errors.Is(err, ErrAlreadyUnlocked) {
		t.Fatalf("twice: %v", err)
	}
	// The Secret Key copy is kept: password checks still work.
	if err := v.VerifyPassword(pw1); err != nil {
		t.Fatalf("verify after biometric unlock: %v", err)
	}
}

func TestUnlockWithMasterKeyRejects(t *testing.T) {
	v, sk := mustCreate(t)
	mk, err := v.BiometricKey(pw1)
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()

	bad := bytes.Clone(mk)
	bad[0] ^= 1
	if err := v.UnlockWithMasterKey(bad, sk); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("flipped key: %v", err)
	}
	if err := v.UnlockWithMasterKey(mk[:31], sk); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("short key: %v", err)
	}
	if err := v.UnlockWithMasterKey(mk, sk[:3]); CodeOf(err) != CodeInvalidArgument {
		t.Fatalf("short secret key: %v", err)
	}
	if !v.IsLocked() {
		t.Fatal("unlocked by a bad key")
	}
}

func TestBiometricKeyStaleAfterPasswordChange(t *testing.T) {
	v, sk := mustCreate(t)
	mk, err := v.BiometricKey(pw1)
	if err != nil {
		t.Fatal(err)
	}
	nh, err := v.ChangePassword(pw2)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.ApplyHeader(nh); err != nil { // what the store does after writing it
		t.Fatal(err)
	}
	v.Lock()
	if err := v.UnlockWithMasterKey(mk, sk); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("stale key after password change: %v", err)
	}
}
