package crypto

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// RFC 5869 Appendix A, test cases 1–3 (SHA-256). Case 3 has an empty salt,
// which is exactly how we derive every sub-key of the master key.
func TestHKDFRFC5869(t *testing.T) {
	tests := []struct {
		name            string
		ikm, salt, info string
		l               int
		okm             string
	}{
		{"case 1", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c", "f0f1f2f3f4f5f6f7f8f9", 42,
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
		{"case 2",
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
			"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
			"b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
			82,
			"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
		{"case 3 (empty salt and info)", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "", 42,
			"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var salt []byte
			if tt.salt != "" {
				salt = unhex(t, tt.salt)
			}
			got, err := hkdfSHA256Len(unhex(t, tt.ikm), salt, string(unhex(t, tt.info)), tt.l)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, unhex(t, tt.okm)) {
				t.Fatalf("got %x", got)
			}
		})
	}
}

func TestDeriveMasterKeyInputChecks(t *testing.T) {
	k32, k16 := make([]byte, 32), make([]byte, 16)
	tests := []struct {
		name         string
		pw, sk, salt []byte
	}{
		{"short pwKey", make([]byte, 31), k16, k16},
		{"long pwKey", make([]byte, 33), k16, k16},
		{"nil Secret Key", k32, nil, k16},
		{"short Secret Key", k32, make([]byte, 15), k16},
		{"long Secret Key", k32, make([]byte, 17), k16},
		{"short salt", k32, k16, make([]byte, 15)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := DeriveMasterKey(tt.pw, tt.sk, tt.salt); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("want ErrInvalidArgument, got %v", err)
			}
		})
	}
	if _, err := DeriveWrappingKey(make([]byte, 31)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("DeriveWrappingKey short key: want ErrInvalidArgument, got %v", err)
	}
}

// Each input must change the master key, and wrap key ≠ master key.
func TestDeriveKeysIndependence(t *testing.T) {
	pw, sk, salt := RandomBytes(32), RandomBytes(16), RandomBytes(16)
	base, err := DeriveMasterKey(pw, sk, salt)
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][3][]byte{
		"pwKey":     {RandomBytes(32), sk, salt},
		"secretKey": {pw, RandomBytes(16), salt},
		"salt":      {pw, sk, RandomBytes(16)},
	} {
		other, err := DeriveMasterKey(args[0], args[1], args[2])
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(base, other) {
			t.Errorf("changing %s did not change the master key", name)
		}
	}
	wrap, err := DeriveWrappingKey(base)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wrap, base) || len(wrap) != KeySize {
		t.Fatal("wrapping key must be a distinct 32-byte key")
	}
}

func TestDeriveBackupKey(t *testing.T) {
	ak := RandomBytes(KeySize)
	bk, err := DeriveBackupKey(ak)
	if err != nil || len(bk) != KeySize || bytes.Equal(bk, ak) {
		t.Fatalf("backup key: %v", err)
	}
	wrap, _ := DeriveWrappingKey(ak)
	if bytes.Equal(bk, wrap) {
		t.Fatal("backup key equals a key with another label")
	}
	again, _ := DeriveBackupKey(ak)
	if !bytes.Equal(bk, again) {
		t.Fatal("not deterministic")
	}
	// Pinned: HKDF-SHA256(ikm = 0x00..1f, salt = empty, info = "vault/backup/v1").
	fixed := make([]byte, 32)
	for i := range fixed {
		fixed[i] = byte(i)
	}
	got, _ := DeriveBackupKey(fixed)
	if want := backupKeyVector; hex.EncodeToString(got) != want {
		t.Fatalf("pinned vector: got %x", got)
	}
	if _, err := DeriveBackupKey(make([]byte, 31)); !errors.Is(err, ErrInvalidArgument) {
		t.Fatal("short key accepted")
	}
}

// SYNTHETIC test vector (fixed public input 0x00..0x1f, not a secret).
// Computed independently with Python's hmac module (RFC 5869, empty salt).
const backupKeyVector = "b4a20441aae6de37e49cd214dd90b02f4edaaf5998b7d3985eb25d78786de687"
