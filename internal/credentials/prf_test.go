package credentials

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/passkey"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

func androidOptions(json1 string) json.RawMessage {
	b, _ := json.Marshal(json1)
	return b
}

func prfCreateOptions(ext string) json.RawMessage {
	return androidOptions(`{"rp":{"id":"github.com"},"user":{"id":"dXNlcg","name":"alice"},"challenge":"YQ","extensions":` + ext + `}`)
}

// signIn answers a request with the only passkey of the item.
func signIn(t *testing.T, s *store.Store, itemID string, options, prf string) (PasskeyGetResult, error) {
	t.Helper()
	rec, err := s.Get(itemID)
	if err != nil {
		t.Fatal(err)
	}
	r := PasskeyGetRequest{PasskeyListRequest: PasskeyListRequest{Caller: web, RPID: "github.com"}, ItemID: itemID}
	for _, f := range rec.Item.Fields {
		if f.Passkey != nil {
			r.FieldID = f.ID
		}
	}
	if options != "" {
		r.Options = androidOptions(`{"rpId":"github.com","challenge":"YQ","extensions":` + options + `}`)
	}
	if prf != "" {
		r.PRF = json.RawMessage(prf)
	}
	cdh := sha256.Sum256([]byte("client data"))
	r.ClientDataHash = base64.RawURLEncoding.EncodeToString(cdh[:])
	return PasskeyGet(s, r, testEnv(t))
}

func TestPasskeyPRF(t *testing.T) {
	s := newVault(t)
	const both = `{"eval":{"first":"b25l","second":"dHdv"}}`
	created, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: prfCreateOptions(`{"prf":` + both + `}`), NewItemName: "g"}, testEnv(t))
	if err != nil || created.Status != StatusOK || created.PRF == nil || created.PRF.Enabled == nil || !*created.PRF.Enabled || created.PRF.Results == nil {
		t.Fatalf("create: %+v %v", created, err)
	}
	want := *created.PRF.Results
	if want.First == want.Second || len(want.First) != 43 || len(want.Second) != 43 {
		t.Fatalf("results %+v", want)
	}

	// Android and Apple ask in different ways and get the same keys, every time.
	for name, in := range map[string][2]string{"android": {`{"prf":` + both + `}`, ""}, "apple": {"", both}} {
		got, err := signIn(t, s, created.ItemID, in[0], in[1])
		if err != nil || got.PRF == nil || got.PRF.Enabled != nil || got.PRF.Results == nil || *got.PRF.Results != want {
			t.Fatalf("%s: %+v %v", name, got.PRF, err)
		}
		if !strings.Contains(got.ResponseJSON, `"prf":{"results":{"first":"`+want.First+`","second":"`+want.Second+`"}}`) {
			t.Fatalf("%s: %s", name, got.ResponseJSON)
		}
		// The keys are never in the part that the website gets signed.
		if auth, _ := base64.RawURLEncoding.DecodeString(got.AuthenticatorData); len(auth) != 37 {
			t.Fatalf("%s: authenticator data of %d bytes", name, len(auth))
		}
	}
	// A value for this passkey goes before the general one; one for another passkey doesn't count.
	got, _ := signIn(t, s, created.ItemID, "", `{"eval":{"first":"b25l"},"evalByCredential":{"`+created.CredentialID+`":{"first":"dHdv"}}}`)
	if got.PRF == nil || got.PRF.Results.First != want.Second || got.PRF.Results.Second != "" {
		t.Fatalf("own value: %+v", got.PRF)
	}
	got, _ = signIn(t, s, created.ItemID, "", `{"eval":{"first":"b25l"},"evalByCredential":{"AAE":{"first":"dHdv"}}}`)
	if got.PRF == nil || got.PRF.Results.First != want.First {
		t.Fatalf("value of another passkey: %+v", got.PRF)
	}
	// Not asked for, or without a value: no result.
	for _, prf := range []string{"", `{}`, `{"evalByCredential":{"AAE":{"first":"dHdv"}}}`} {
		if got, err := signIn(t, s, created.ItemID, "", prf); err != nil || got.Status != StatusOK || got.PRF != nil || strings.Contains(got.ResponseJSON, "prf") {
			t.Fatalf("%q: %+v %v", prf, got, err)
		}
	}
	if got, err := signIn(t, s, created.ItemID, "", `{"eval":{}}`); vault.CodeOf(err) != vault.CodeInvalidArgument || got.Signature != "" {
		t.Fatalf("broken request: %+v %v", got, err)
	}
}

func TestPasskeyPRFWhenCreating(t *testing.T) {
	s := newVault(t)
	// Not asked for: not mentioned, but it works later.
	plain, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: prfCreateOptions(`{}`), NewItemName: "a"}, testEnv(t))
	if err != nil || plain.PRF != nil || strings.Contains(plain.ResponseJSON, "prf") {
		t.Fatalf("%+v %v", plain, err)
	}
	if got, _ := signIn(t, s, plain.ItemID, "", `{"eval":{"first":"b25l"}}`); got.PRF == nil || got.PRF.Results == nil {
		t.Fatalf("later: %+v", got)
	}
	// Apple's way, only asking whether it's possible.
	apple := PasskeyCreateRequest{Caller: Caller{Kind: CallerOS, Domain: "github.com"}, RPID: "github.com", UserHandle: "Ym9i",
		NewItemName: "b", PRF: json.RawMessage(`{}`)}
	asked, err := PasskeyCreate(s, apple, testEnv(t))
	if err != nil || asked.PRF == nil || !*asked.PRF.Enabled || asked.PRF.Results != nil {
		t.Fatalf("%+v %v", asked, err)
	}
	// A broken request saves nothing.
	before, _, _ := s.Tree()
	n, _ := before.AllItems()
	apple.PRF = json.RawMessage(`{"eval":{"first":"***"}}`)
	if _, err := PasskeyCreate(s, apple, testEnv(t)); vault.CodeOf(err) != vault.CodeInvalidArgument {
		t.Fatalf("broken request: %v", err)
	}
	after, _, _ := s.Tree()
	if m, _ := after.AllItems(); len(m) != len(n) {
		t.Fatal("a broken request saved a passkey")
	}
}

// Passkeys from version 1.0 and imported ones have no secret. They still sign in, but
// must never make up a key.
func TestPasskeyWithoutPRFSecret(t *testing.T) {
	s := newVault(t)
	c, err := passkey.Create("github.com")
	if err != nil {
		t.Fatal(err)
	}
	f, err := vault.NewPasskeyField("Passkey", vault.NewPasskey{CredentialID: c.CredentialID, RPID: "github.com",
		UserHandle: []byte("user"), PrivateKey: c.PrivateKey})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.AddItemWithPasskey(vault.Item{Name: "old"}, f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := signIn(t, s, id, "", `{"eval":{"first":"b25l"}}`)
	if err != nil || got.Status != StatusOK || got.Signature == "" || got.PRF != nil {
		t.Fatalf("%+v %v", got, err)
	}

	// Replacing it loses no key. The new passkey has one, so replacing that does.
	replace := func(again bool) PasskeyCreateResult {
		t.Helper()
		rec, err := s.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		r, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, RPID: "github.com",
			UserHandle: base64.RawURLEncoding.EncodeToString([]byte("user")), ItemID: id, Rev: vault.Rev(rec), Replace: again}, testEnv(t))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := replace(false); r.Status != StatusExists || r.HasPRF {
		t.Fatalf("old passkey: %+v", r)
	}
	if r := replace(true); r.Status != StatusOK || r.HasPRF {
		t.Fatalf("replaced: %+v", r)
	}
	if r := replace(false); r.Status != StatusExists || !r.HasPRF {
		t.Fatalf("new passkey: %+v", r)
	}
}
