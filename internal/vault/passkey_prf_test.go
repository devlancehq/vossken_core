package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// SYNTHETIC: 32 equal bytes.
var testPRFSecret = bytes.Repeat([]byte{7}, 32)

func passkeyFieldWithExt(ext string) string {
	return `{"id":"p1","kind":"passkey","label":"Passkey","value":` +
		strings.Replace(testPasskeyValue(1), `"ext":{}`, `"ext":`+ext, 1) + `,"hidden":true}`
}

func prfSecretOf(t *testing.T, f Field) []byte {
	t.Helper()
	var got []byte
	if err := f.UsePRFSecret(func(b []byte) error { got = bytes.Clone(b); return nil }); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNewPasskeyFieldPRF(t *testing.T) {
	pk := NewPasskey{CredentialID: make([]byte, 16), RPID: "example.com", UserHandle: []byte("u"),
		PrivateKey: []byte("SYNTHETIC-KEY"), PRFSecret: testPRFSecret}
	f, err := NewPasskeyField("Passkey", pk)
	if err != nil || !f.Passkey.HasPRF || !bytes.Equal(prfSecretOf(t, f), testPRFSecret) {
		t.Fatalf("%+v %v", f.Passkey, err)
	}
	// Reading it once doesn't destroy the stored value.
	if !bytes.Equal(prfSecretOf(t, f), testPRFSecret) {
		t.Fatal("the secret is gone after the first use")
	}
	if dump, _ := json.Marshal(f.Passkey); bytes.Contains(dump, []byte(base64.StdEncoding.EncodeToString(testPRFSecret))) {
		t.Fatal("PRF secret kept in PasskeyInfo")
	}

	pk.PRFSecret = nil
	f, err = NewPasskeyField("Passkey", pk)
	if err != nil || f.Passkey.HasPRF || !bytes.Contains(f.raw, []byte(`"ext":{}`)) {
		t.Fatalf("without a secret: %+v %v", f.Passkey, err)
	}
	if err := f.UsePRFSecret(func([]byte) error { t.Fatal("called"); return nil }); !errors.Is(err, ErrNotPasskey) {
		t.Fatalf("secret of a passkey without one: %v", err)
	}
	for _, n := range []int{0, 16, 31, 33} {
		pk.PRFSecret = make([]byte, n)
		if _, err := NewPasskeyField("Passkey", pk); err == nil {
			t.Errorf("secret of %d bytes accepted", n)
		}
	}
}

func TestPasskeyExtDecoding(t *testing.T) {
	good := base64.StdEncoding.EncodeToString(testPRFSecret)
	f := decodeField(json.RawMessage(passkeyFieldWithExt(`{"prfSecret":"` + good + `","future":{"a":1}}`)))
	if f.Passkey == nil || !f.Passkey.HasPRF {
		t.Fatalf("%+v", f)
	}
	if f := decodeField(json.RawMessage(passkeyFieldWithExt(`{"future":1}`))); f.Passkey == nil || f.Passkey.HasPRF {
		t.Fatalf("unknown key: %+v", f)
	}
	for _, ext := range []string{`{"prfSecret":""}`, `{"prfSecret":null}`, `{"prfSecret":5}`, `{"prfSecret":"***"}`,
		`{"prfSecret":"` + base64.StdEncoding.EncodeToString(testPRFSecret[:31]) + `"}`,
		`{"prfSecret":"` + good + `","prfSecret":"` + good + `"}`} {
		if f := decodeField(json.RawMessage(passkeyFieldWithExt(ext))); !f.IsUnknown() || f.Passkey != nil {
			t.Errorf("not unknown: %s", ext)
		}
	}
}

// An edit of the item keeps the secret, or the user's data would stay locked.
func TestEditKeepsPRFSecret(t *testing.T) {
	v, _ := mustCreate(t)
	pkField := passkeyFieldWithExt(`{"prfSecret":"` + base64.StdEncoding.EncodeToString(testPRFSecret) + `","future":1}`)
	rec := mustOpen(t, v, sealPlaintext(t, v, `{"schema":1,"kind":"item","name":"A","folderId":null,"createdAt":"2026-11-25T10:00:00Z","fields":[`+
		`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},`+pkField+`]}`))
	sr, err := v.UpdateItem(dev1, rec, Item{Name: "B", Fields: []Field{rec.Item.Fields[0]}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, sr)); !strings.Contains(got, pkField) {
		t.Fatalf("passkey changed:\n%s", got)
	}
	if got := prfSecretOf(t, mustOpen(t, v, sr).Item.Fields[1]); !bytes.Equal(got, testPRFSecret) {
		t.Fatal("another secret after the edit")
	}
}
