package crypto

import (
	"bytes"
	"errors"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// draft-irtf-cfrg-xchacha-03 A.3.1. Our blob format adds a version byte to the
// associated data, so this checks the primitive we build on (x/crypto NewX).
func TestXChaChaDraftVector(t *testing.T) {
	key := unhex(t, "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
	nonce := unhex(t, "404142434445464748494a4b4c4d4e4f5051525354555657")
	ad := unhex(t, "50515253c0c1c2c3c4c5c6c7")
	pt := []byte("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.")
	want := unhex(t, "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb"+
		"731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452"+
		"2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9"+
		"21f9664c97637da9768812f615c68b13b52e"+
		"c0875924c1c7987947deafd8780acf49")
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	if got := aead.Seal(nil, nonce, pt, ad); !bytes.Equal(got, want) {
		t.Fatalf("got %x", got)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	key := RandomBytes(KeySize)
	for _, pt := range [][]byte{nil, {}, []byte("x"), bytes.Repeat([]byte("secret"), 1000)} {
		blob, err := Seal(key, pt, "aad")
		if err != nil {
			t.Fatal(err)
		}
		if len(blob) != BlobOverhead+len(pt) || blob[0] != BlobVersion1 {
			t.Fatalf("bad blob layout: len %d", len(blob))
		}
		got, err := Open(key, blob, "aad")
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, pt) {
			t.Fatal("round trip mismatch")
		}
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	key := RandomBytes(KeySize)
	a, _ := Seal(key, []byte("same"), "aad")
	b, _ := Seal(key, []byte("same"), "aad")
	if bytes.Equal(a[1:1+NonceSize], b[1:1+NonceSize]) {
		t.Fatal("nonce reused")
	}
}

func TestSealOpenKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := Seal(make([]byte, n), nil, "a"); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Seal key %d: want ErrInvalidArgument, got %v", n, err)
		}
		if _, err := Open(make([]byte, n), make([]byte, BlobOverhead), "a"); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("Open key %d: want ErrInvalidArgument, got %v", n, err)
		}
	}
}

// Every way of damaging a blob must fail, and with ErrAuthFailed only.
func TestOpenTamper(t *testing.T) {
	key := RandomBytes(KeySize)
	blob, err := Seal(key, []byte("hello vossken"), "vault:x|item|y|v1")
	if err != nil {
		t.Fatal(err)
	}

	// Flip each bit after the version byte (nonce, ciphertext, tag).
	for i := 1; i < len(blob); i++ {
		for bit := range 8 {
			bad := bytes.Clone(blob)
			bad[i] ^= 1 << bit
			if _, err := Open(key, bad, "vault:x|item|y|v1"); !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("byte %d bit %d: want ErrAuthFailed, got %v", i, bit, err)
			}
		}
	}

	cases := map[string]struct {
		key  []byte
		blob []byte
		aad  string
	}{
		"wrong key":       {RandomBytes(KeySize), blob, "vault:x|item|y|v1"},
		"wrong aad":       {key, blob, "vault:x|item|z|v1"},
		"empty aad":       {key, blob, ""},
		"aad extra byte":  {key, blob, "vault:x|item|y|v1 "},
		"truncated tag":   {key, blob[:len(blob)-1], "vault:x|item|y|v1"},
		"extra byte":      {key, append(bytes.Clone(blob), 0), "vault:x|item|y|v1"},
		"only header":     {key, blob[:1+NonceSize], "vault:x|item|y|v1"},
		"empty":           {key, nil, "vault:x|item|y|v1"},
		"min size zeroes": {key, append([]byte{BlobVersion1}, make([]byte, NonceSize+TagSize)...), "vault:x|item|y|v1"},
	}
	for name, c := range cases {
		if _, err := Open(c.key, c.blob, c.aad); !errors.Is(err, ErrAuthFailed) {
			t.Errorf("%s: want ErrAuthFailed, got %v", name, err)
		}
	}
}

func TestOpenUnknownVersion(t *testing.T) {
	key := RandomBytes(KeySize)
	blob, _ := Seal(key, []byte("x"), "a")
	for _, v := range []byte{0x00, 0x02, 0xff} {
		bad := bytes.Clone(blob)
		bad[0] = v
		if _, err := Open(key, bad, "a"); !errors.Is(err, ErrUnknownBlobVersion) {
			t.Errorf("version %#x: want ErrUnknownBlobVersion, got %v", v, err)
		}
	}
}

// The version byte must be part of the associated data: a blob sealed with
// the bare AAD string (no version prefix) must not open.
func TestVersionByteIsAuthenticated(t *testing.T) {
	key := RandomBytes(KeySize)
	nonce := RandomBytes(NonceSize)
	aead, _ := chacha20poly1305.NewX(key)
	blob := append([]byte{BlobVersion1}, nonce...)
	blob = aead.Seal(blob, nonce, []byte("x"), []byte("a")) // AD without version byte
	if _, err := Open(key, blob, "a"); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("want ErrAuthFailed, got %v", err)
	}
}

func FuzzOpen(f *testing.F) {
	key := bytes.Repeat([]byte{7}, KeySize)
	valid, _ := Seal(key, []byte("seed"), "aad")
	f.Add(valid, "aad")
	f.Add([]byte{}, "")
	f.Add([]byte{BlobVersion1}, "aad")
	f.Fuzz(func(t *testing.T, blob []byte, aad string) {
		pt, err := Open(key, blob, aad)
		if err == nil {
			// Only a real Seal output can open; re-seal must round-trip.
			again, err := sealWithNonce(key, blob[1:1+NonceSize], pt, aad)
			if err != nil || !bytes.Equal(again, blob) {
				t.Fatalf("opened a blob that Seal would not produce")
			}
			return
		}
		if !errors.Is(err, ErrAuthFailed) && !errors.Is(err, ErrUnknownBlobVersion) {
			t.Fatalf("unexpected error type: %v", err)
		}
	})
}
