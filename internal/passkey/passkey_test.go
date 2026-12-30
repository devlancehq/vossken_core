package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
)

// --- a tiny CBOR DECODER for tests only: an independent read of what Create builds ---

type dec struct {
	b []byte
	i int
}

func (d *dec) head() (major byte, arg uint64) {
	ib := d.b[d.i]
	d.i++
	major, ai := ib>>5, ib&0x1f
	switch {
	case ai < 24:
		return major, uint64(ai)
	case ai == 24:
		arg = uint64(d.b[d.i])
		d.i++
	case ai == 25:
		arg = uint64(binary.BigEndian.Uint16(d.b[d.i:]))
		d.i += 2
	case ai == 26:
		arg = uint64(binary.BigEndian.Uint32(d.b[d.i:]))
		d.i += 4
	default:
		arg = binary.BigEndian.Uint64(d.b[d.i:])
		d.i += 8
	}
	return major, arg
}

func (d *dec) value() any {
	major, arg := d.head()
	switch major {
	case 0:
		return int64(arg)
	case 1:
		return -1 - int64(arg)
	case 2:
		v := d.b[d.i : d.i+int(arg)]
		d.i += int(arg)
		return v
	case 3:
		v := string(d.b[d.i : d.i+int(arg)])
		d.i += int(arg)
		return v
	case 5:
		m := map[any]any{}
		for range arg {
			k := d.value()
			m[k] = d.value()
		}
		return m
	}
	panic("unexpected CBOR major type")
}

func decodeAll(t *testing.T, b []byte) any {
	t.Helper()
	d := &dec{b: b}
	v := d.value()
	if d.i != len(b) {
		t.Fatalf("trailing CBOR bytes: %d", len(b)-d.i)
	}
	return v
}

func TestCBORVectors(t *testing.T) {
	// RFC 8949 Appendix A.
	cases := []struct {
		v    cborValue
		want string
	}{
		{cborInt(0), "00"}, {cborInt(23), "17"}, {cborInt(24), "1818"}, {cborInt(1000), "1903e8"},
		{cborInt(1000000), "1a000f4240"}, {cborInt(-1), "20"}, {cborInt(-7), "26"}, {cborInt(-1000), "3903e7"},
		{cborBytes{1, 2, 3, 4}, "4401020304"}, {cborText("IETF"), "6449455446"}, {cborMap{}, "a0"},
		{cborMap{{cborInt(1), cborInt(2)}, {cborInt(3), cborInt(4)}}, "a201020304"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(cborEncode(c.v)); got != c.want {
			t.Errorf("%v: got %s, want %s", c.v, got, c.want)
		}
	}
}

func TestCreateRegistrationData(t *testing.T) {
	c, err := Create("passkeys.io")
	if err != nil {
		t.Fatal(err)
	}
	att := decodeAll(t, c.AttestationObject).(map[any]any)
	if len(att) != 3 || att["fmt"] != "none" || len(att["attStmt"].(map[any]any)) != 0 {
		t.Fatalf("attestation object: %v", att)
	}
	// Canonical order: "fmt" (3) < "attStmt" (7) < "authData" (8) — check the raw prefix.
	if !bytes.HasPrefix(c.AttestationObject, []byte{0xa3, 0x63, 'f', 'm', 't'}) {
		t.Fatal("attestation object not in canonical order")
	}
	auth := att["authData"].([]byte)
	if !bytes.Equal(auth, c.AuthenticatorData) {
		t.Fatal("authData differs")
	}
	rph := sha256.Sum256([]byte("passkeys.io"))
	if !bytes.Equal(auth[:32], rph[:]) {
		t.Fatal("rpIdHash")
	}
	if auth[32] != FlagUP|FlagUV|FlagBE|FlagBS|FlagAT {
		t.Fatalf("flags %x", auth[32])
	}
	if binary.BigEndian.Uint32(auth[33:37]) != 0 {
		t.Fatal("sign count must be 0")
	}
	if !bytes.Equal(auth[37:53], make([]byte, 16)) {
		t.Fatal("AAGUID must be zero")
	}
	n := int(binary.BigEndian.Uint16(auth[53:55]))
	if n != 16 || !bytes.Equal(auth[55:55+n], c.CredentialID) {
		t.Fatal("credential id")
	}
	cose := decodeAll(t, auth[55+n:]).(map[any]any)
	if cose[int64(1)] != int64(2) || cose[int64(3)] != int64(-7) || cose[int64(-1)] != int64(1) {
		t.Fatalf("COSE key header: %v", cose)
	}
	pub, err := x509.ParsePKIXPublicKey(c.PublicKeySPKI)
	if err != nil {
		t.Fatal(err)
	}
	ep := pub.(*ecdsa.PublicKey)
	raw, _ := ep.Bytes()
	if !bytes.Equal(raw[1:33], cose[int64(-2)].([]byte)) || !bytes.Equal(raw[33:], cose[int64(-3)].([]byte)) {
		t.Fatal("COSE key doesn't match the SPKI key")
	}
	// The private key belongs to that public key.
	k, err := x509.ParsePKCS8PrivateKey(c.PrivateKey)
	if err != nil || !k.(*ecdsa.PrivateKey).PublicKey.Equal(ep) {
		t.Fatal("private key doesn't match")
	}
}

func TestSignVerifies(t *testing.T) {
	c, err := Create("example.com")
	if err != nil {
		t.Fatal(err)
	}
	cdh := sha256.Sum256([]byte(`{"type":"webauthn.get","challenge":"abc","origin":"https://example.com"}`))
	auth, sig, err := Sign(c.PrivateKey, "example.com", cdh[:])
	if err != nil {
		t.Fatal(err)
	}
	if len(auth) != 37 || auth[32] != FlagUP|FlagUV|FlagBE|FlagBS {
		t.Fatalf("assertion authData %x", auth)
	}
	pub, _ := x509.ParsePKIXPublicKey(c.PublicKeySPKI)
	digest := sha256.Sum256(append(append([]byte{}, auth...), cdh[:]...))
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("signature doesn't verify")
	}
	if _, _, err := Sign(c.PrivateKey, "example.com", cdh[:31]); !errors.Is(err, ErrBadInput) {
		t.Fatal("short clientDataHash accepted")
	}
	if _, _, err := Sign([]byte("junk"), "example.com", cdh[:]); !errors.Is(err, ErrBadKey) {
		t.Fatal("junk key accepted")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P384(), bytes.NewReader(bytes.Repeat([]byte{7}, 200)))
	if other != nil {
		p384, _ := x509.MarshalPKCS8PrivateKey(other)
		if _, _, err := Sign(p384, "example.com", cdh[:]); !errors.Is(err, ErrBadKey) {
			t.Fatal("P-384 key accepted")
		}
	}
}

func TestParseCreationOptions(t *testing.T) {
	good := `{"rp":{"id":"passkeys.io","name":"P"},"user":{"id":"dXNlcg","name":"alice","displayName":"Alice"},
	"challenge":"Y2hhbGxlbmdl","pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}],
	"excludeCredentials":[{"id":"AAECAw","type":"public-key"}],"authenticatorSelection":{"residentKey":"required"},"future":1}`
	r, err := ParseCreationOptions([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if r.RPID != "passkeys.io" || string(r.UserHandle) != "user" || r.UserName != "alice" ||
		len(r.ExcludeCredentials) != 1 || !bytes.Equal(r.ExcludeCredentials[0], []byte{0, 1, 2, 3}) {
		t.Fatalf("%+v", r)
	}
	bad := map[string]string{
		"no ES256":      `{"rp":{},"user":{"id":"dXNlcg"},"challenge":"YQ","pubKeyCredParams":[{"type":"public-key","alg":-257}]}`,
		"no challenge":  `{"rp":{},"user":{"id":"dXNlcg"}}`,
		"no user id":    `{"rp":{},"user":{"id":""},"challenge":"YQ"}`,
		"long user id":  `{"rp":{},"user":{"id":"` + EncodeID(make([]byte, 65)) + `"},"challenge":"YQ"}`,
		"empty rp id":   `{"rp":{"id":""},"user":{"id":"dXNlcg"},"challenge":"YQ"}`,
		"wrong type":    `{"rp":{"id":5},"user":{"id":"dXNlcg"},"challenge":"YQ"}`,
		"not json":      `{`,
		"trailing data": `{"rp":{},"user":{"id":"dXNlcg"},"challenge":"YQ"} {}`,
		"bad b64":       `{"rp":{},"user":{"id":"***"},"challenge":"YQ"}`,
	}
	for name, b := range bad {
		if _, err := ParseCreationOptions([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseCreationOptions([]byte(bad["no ES256"])); !errors.Is(err, ErrNotSupported) {
		t.Error("no ES256 must be NotSupported")
	}
	// Empty pubKeyCredParams = ES256 or RS256 → accepted.
	if _, err := ParseCreationOptions([]byte(`{"rp":{},"user":{"id":"dXNlcg"},"challenge":"YQ","pubKeyCredParams":[]}`)); err != nil {
		t.Error(err)
	}
}

func TestParseRequestOptions(t *testing.T) {
	r, err := ParseRequestOptions([]byte(`{"challenge":"YQ","rpId":"github.com","allowCredentials":[{"id":"AAE","type":"public-key"}],"userVerification":"required"}`))
	if err != nil || r.RPID != "github.com" || len(r.AllowCredentials) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	for _, b := range []string{`{}`, `{"challenge":""}`, `{"challenge":"YQ","rpId":""}`, `[]`, ``} {
		if _, err := ParseRequestOptions([]byte(b)); err == nil {
			t.Errorf("%q accepted", b)
		}
	}
}

func FuzzParseOptions(f *testing.F) {
	f.Add([]byte(`{"rp":{"id":"a.com"},"user":{"id":"dXNlcg"},"challenge":"YQ"}`))
	f.Add([]byte(`{"challenge":"YQ","rpId":"a.com","allowCredentials":[{"id":"AAE"}]}`))
	f.Add([]byte(`{"challenge":"YQ","extensions":{"prf":{"eval":{"first":"YQ"},"evalByCredential":{"AAE":{"first":"YQ","second":"YQ"}}}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := ParseCreationOptions(b); err == nil && (len(r.UserHandle) == 0 || len(r.UserHandle) > 64) {
			t.Fatal("bad user handle accepted")
		}
		_, _ = ParseRequestOptions(b)
	})
}
