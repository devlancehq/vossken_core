package crypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// compositionVectors mirrors testdata/composition_v1.json. That file was made
// by testdata/gen_composition_v1.py, independently of this Go code (OpenSSL
// Argon2id, Python HKDF, pure-Python XChaCha20-Poly1305). Never regenerate it
// from the Go code: then it would only test the code against itself.
type compositionVectors struct {
	Password string `json:"password"`
	Salt     string `json:"salt"`
	KDF      struct {
		Alg       string `json:"alg"`
		Time      uint32 `json:"time"`
		MemoryKiB uint32 `json:"memoryKiB"`
		Threads   uint8  `json:"threads"`
	} `json:"kdf"`
	SecretKey, SecretKeyDisplay                   string
	PwKey, MasterKey, WrappingKey                 string
	VaultID, RecordID, DeviceID                   string
	VersionVector, ModifiedAt                     string
	Deleted                                       bool
	AccountKey, ItemKey                           string
	AccountKeyAAD, ItemKeyAAD, RecordAAD          string
	AccountKeyNonce, ItemKeyNonce, RecordNonce    string
	RecordPlaintext                               string
	WrappedAccountKey, WrappedItemKey, RecordBlob string
}

func loadComposition(t *testing.T) compositionVectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/composition_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v compositionVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestCompositionV1 walks the whole key hierarchy from password + Secret Key
// down to a record and checks every intermediate value.
func TestCompositionV1(t *testing.T) {
	v := loadComposition(t)
	eq := func(name string, got []byte, wantHex string) {
		t.Helper()
		if !bytes.Equal(got, unhex(t, wantHex)) {
			t.Fatalf("%s mismatch: got %x", name, got)
		}
	}

	sk, err := ParseSecretKey([]byte(v.SecretKeyDisplay))
	if err != nil {
		t.Fatal(err)
	}
	eq("secretKey", sk, v.SecretKey)

	p := KDFParams{Alg: v.KDF.Alg, Time: v.KDF.Time, MemoryKiB: v.KDF.MemoryKiB, Threads: v.KDF.Threads, Salt: unhex(t, v.Salt)}
	pwKey, err := DerivePasswordKey([]byte(v.Password), p)
	if err != nil {
		t.Fatal(err)
	}
	eq("pwKey", pwKey, v.PwKey)

	master, err := DeriveMasterKey(pwKey, sk, p.Salt)
	if err != nil {
		t.Fatal(err)
	}
	eq("masterKey", master, v.MasterKey)

	wrap, err := DeriveWrappingKey(master)
	if err != nil {
		t.Fatal(err)
	}
	eq("wrappingKey", wrap, v.WrappingKey)

	acctAAD, _ := AccountKeyAAD(v.VaultID)
	itemAAD, _ := ItemKeyAAD(v.VaultID, v.RecordID)
	recAAD, err := RecordAAD(RecordAADInput{
		VaultID: v.VaultID, RecordID: v.RecordID, VersionVector: v.VersionVector,
		Deleted: v.Deleted, ModifiedAt: v.ModifiedAt, ModifiedBy: v.DeviceID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if acctAAD != v.AccountKeyAAD || itemAAD != v.ItemKeyAAD || recAAD != v.RecordAAD {
		t.Fatalf("AAD mismatch:\n%s\n%s\n%s", acctAAD, itemAAD, recAAD)
	}

	// Open the chain.
	acct, err := Open(wrap, unhex(t, v.WrappedAccountKey), acctAAD)
	if err != nil {
		t.Fatal(err)
	}
	eq("accountKey", acct, v.AccountKey)
	item, err := Open(acct, unhex(t, v.WrappedItemKey), itemAAD)
	if err != nil {
		t.Fatal(err)
	}
	eq("itemKey", item, v.ItemKey)
	rec, err := Open(item, unhex(t, v.RecordBlob), recAAD)
	if err != nil {
		t.Fatal(err)
	}
	if string(rec) != v.RecordPlaintext {
		t.Fatal("record plaintext mismatch")
	}

	// Seal with the pinned nonces reproduces the exact blobs.
	for _, c := range []struct {
		name           string
		key, nonce, pt []byte
		aad, want      string
	}{
		{"wrappedAccountKey", wrap, unhex(t, v.AccountKeyNonce), acct, acctAAD, v.WrappedAccountKey},
		{"wrappedItemKey", acct, unhex(t, v.ItemKeyNonce), item, itemAAD, v.WrappedItemKey},
		{"recordBlob", item, unhex(t, v.RecordNonce), rec, recAAD, v.RecordBlob},
	} {
		got, err := sealWithNonce(c.key, c.nonce, c.pt, c.aad)
		if err != nil {
			t.Fatal(err)
		}
		eq(c.name, got, c.want)
	}
}

// Wrong password and wrong Secret Key must fail in exactly the same way when
// opening the account key (the vault layer turns it into WRONG_PASSWORD).
func TestWrongPasswordAndWrongSecretKeySameError(t *testing.T) {
	v := loadComposition(t)
	p := KDFParams{Alg: v.KDF.Alg, Time: v.KDF.Time, MemoryKiB: v.KDF.MemoryKiB, Threads: v.KDF.Threads, Salt: unhex(t, v.Salt)}
	sk := unhex(t, v.SecretKey)
	acctAAD, _ := AccountKeyAAD(v.VaultID)
	wrapped := unhex(t, v.WrappedAccountKey)

	tryOpen := func(password string, secretKey []byte) error {
		pwKey, err := DerivePasswordKey([]byte(password), p)
		if err != nil {
			t.Fatal(err)
		}
		master, err := DeriveMasterKey(pwKey, secretKey, p.Salt)
		if err != nil {
			t.Fatal(err)
		}
		wrap, err := DeriveWrappingKey(master)
		if err != nil {
			t.Fatal(err)
		}
		_, err = Open(wrap, wrapped, acctAAD)
		return err
	}

	wrongSK := bytes.Clone(sk)
	wrongSK[0] ^= 1
	errPw := tryOpen(v.Password+"!", sk)
	errSK := tryOpen(v.Password, wrongSK)
	if !errors.Is(errPw, ErrAuthFailed) || !errors.Is(errSK, ErrAuthFailed) {
		t.Fatalf("want ErrAuthFailed for both, got %v / %v", errPw, errSK)
	}
	if errPw.Error() != errSK.Error() {
		t.Fatalf("errors differ: %q vs %q", errPw, errSK)
	}
}
