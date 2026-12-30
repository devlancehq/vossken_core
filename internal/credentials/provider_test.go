package credentials

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

func newVault(t *testing.T) *store.Store {
	t.Helper()
	s, sk, err := store.Create(filepath.Join(t.TempDir(), "vault.db"), []byte("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	crypto.Wipe(sk)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func addItem(t *testing.T, s *store.Store, name string, folder *string, fields ...vault.Field) string {
	t.Helper()
	id, err := s.AddItem(vault.Item{Name: name, FolderID: folder, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func website(v string) vault.Field {
	return vault.Field{Kind: vault.FieldURL, Label: "Website", Value: v}
}
func user(v string) vault.Field {
	return vault.Field{Kind: vault.FieldUsername, Label: "Username", Value: v}
}
func pass(v string) vault.Field {
	return vault.Field{Kind: vault.FieldPassword, Label: "Password", Value: v}
}

func testEnv(t *testing.T) Env {
	dir := t.TempDir()
	return Env{AssetLinksCache: filepath.Join(dir, "assetlinks.json"), LastUsed: filepath.Join(dir, "passkeys-used.json"),
		Now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
}

var web = Caller{Kind: CallerWeb, Origin: "https://login.github.com"}

func TestCandidatesAndFillWeb(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	folder, err := s.AddFolder("Work", nil)
	if err != nil {
		t.Fatal(err)
	}
	gh := addItem(t, s, "GitHub", &folder, website("github.com"), user("alice"), pass("s3cret-GH"),
		vault.Field{Kind: vault.FieldTOTP, Label: "2FA", TOTP: &vault.TOTPValue{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}})
	other := addItem(t, s, "Evil", nil, website("https://github.com.evil.com"), pass("x"))
	noSite := addItem(t, s, "Notes", nil, vault.Field{Kind: vault.FieldNote, Label: "N", Value: "hello"})

	res, err := Candidates(s, web, env)
	if err != nil || res.Status != StatusOK || res.Site != "github.com" || len(res.Items) != 3 {
		t.Fatalf("%+v %v", res, err)
	}
	first := res.Items[0]
	if first.ItemID != gh || !first.Matches || first.Reason != "" || first.Username != "alice" ||
		len(first.Location) != 1 || first.Location[0] != "Work" || first.Website != "github.com" || !first.HasTOTP {
		t.Fatalf("first row %+v", first)
	}
	reasons, sites := map[string]string{}, map[string]string{}
	for _, c := range res.Items[1:] {
		reasons[c.ItemID], sites[c.ItemID] = c.Reason, c.Website
		if c.HasTOTP {
			t.Fatalf("2FA code without a field: %+v", c)
		}
	}
	if sites[other] != "evil.com" || sites[noSite] != "" {
		t.Fatalf("websites %v", sites)
	}
	if reasons[other] != StatusOtherSite || reasons[noSite] != StatusNoWebsite {
		t.Fatalf("reasons %v", reasons)
	}
	out, _ := json.Marshal(res)
	if bytes.Contains(out, []byte("s3cret-GH")) || bytes.Contains(out, []byte("JBSWY3DP")) {
		t.Fatal("hidden value in the list")
	}

	f, err := Fill(s, FillRequest{Caller: web, ItemID: gh, WantTOTP: true}, env)
	if err != nil || f.Status != StatusOK || f.Username != "alice" || f.Password != "s3cret-GH" || len(f.TOTP) != 6 {
		t.Fatalf("fill %+v %v", f, err)
	}
	if f, _ := Fill(s, FillRequest{Caller: web, ItemID: gh}, env); f.TOTP != "" {
		t.Fatal("2FA code filled without a one-time-code field")
	}
	if f, _ := Fill(s, FillRequest{Caller: web, ItemID: other}, env); f.Status != StatusOtherSite || f.Password != "" {
		t.Fatalf("hand-picked other site filled: %+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: Caller{Kind: CallerWeb, Origin: "http://github.com"}, ItemID: gh}, env); f.Status != StatusSiteRefused || f.Password != "" {
		t.Fatalf("http filled: %+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: web, ItemID: gh, FillAnyway: true}, env); f.Status != StatusOK {
		t.Fatal("FillAnyway changes web")
	}
	// Email instead of username.
	em := addItem(t, s, "Mail", nil, website("github.com"), vault.Field{Kind: vault.FieldEmail, Label: "Email", Value: "a@b.c"}, pass("p"))
	if f, _ := Fill(s, FillRequest{Caller: web, ItemID: em}, env); f.Username != "a@b.c" {
		t.Fatalf("email fallback: %+v", f)
	}
}

// Apple doesn't always name the site or app. Nothing matches then, and a fill
// needs the user's "Fill anyway". A named site keeps its rules.
func TestCandidatesAndFillUnnamedCaller(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	gh := addItem(t, s, "GitHub", nil, website("github.com"), user("alice"), pass("s3cret-GH"),
		vault.Field{Kind: vault.FieldTOTP, Label: "2FA", TOTP: &vault.TOTPValue{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}})
	unnamed := Caller{Kind: CallerOS}

	res, err := Candidates(s, unnamed, env)
	if err != nil || res.Status != StatusOK || res.Site != "" || len(res.Items) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if c := res.Items[0]; c.Matches || c.Reason != "" || c.Website != "github.com" {
		t.Fatalf("row %+v", c)
	}

	f, err := Fill(s, FillRequest{Caller: unnamed, ItemID: gh, WantTOTP: true}, env)
	if err != nil || f.Status != StatusNotVerified || f.Domain != "github.com" || f.Password != "" || f.TOTP != "" {
		t.Fatalf("filled without a question: %+v %v", f, err)
	}
	f, err = Fill(s, FillRequest{Caller: unnamed, ItemID: gh, WantTOTP: true, FillAnyway: true}, env)
	if err != nil || f.Status != StatusOK || f.Password != "s3cret-GH" || len(f.TOTP) != 6 {
		t.Fatalf("fill anyway: %+v %v", f, err)
	}

	for _, c := range []Caller{{Kind: CallerOS, Domain: "example.com"}, {Kind: CallerOS, Domain: "localhost"}, {Kind: CallerWeb}} {
		if f, _ := Fill(s, FillRequest{Caller: c, ItemID: gh, FillAnyway: true}, env); f.Status == StatusOK || f.Password != "" {
			t.Fatalf("%+v filled: %+v", c, f)
		}
	}
	if r, _ := LoginMatches(s, SaveRequest{Caller: unnamed, Username: "a", Password: "p"}, env); r.Status != StatusSiteRefused {
		t.Fatalf("save %+v", r)
	}
}

func TestCandidatesDontShowHiddenWebsite(t *testing.T) {
	s := newVault(t)
	hidden := website("secret-site.com")
	hidden.Hidden = true
	addItem(t, s, "Hidden", nil, hidden, pass("x"))
	res, err := Candidates(s, web, testEnv(t))
	if err != nil || len(res.Items) != 1 || res.Items[0].Reason != StatusOtherSite || res.Items[0].Website != "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestFillApp(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	gh := addItem(t, s, "GitHub", nil, website("github.com"), user("alice"), pass("pw"))
	app := Caller{Kind: CallerApp, Package: "com.github.android", Certs: []string{hex32(certA)}}

	// No cache entry yet → listed but not matching; fill → notVerified; Fill anyway → fills.
	res, _ := Candidates(s, app, env)
	if res.Items[0].Matches {
		t.Fatal("matching without asset links")
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: gh}, env); f.Status != StatusNotVerified || f.Password != "" || f.Domain != "github.com" {
		t.Fatalf("%+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: gh, FillAnyway: true}, env); f.Status != StatusOK || f.Password != "pw" {
		t.Fatalf("fill anyway: %+v", f)
	}
	// Verified through the (fake) fetch → matching, fill ok.
	ff := &fakeFetch{body: links("com.github.android", certA, RelationLoginCreds)}
	if !AssetLinksCheck(t.Context(), env.AssetLinksCache, "github.com", app.Package, [][]byte{certA[:]}, env.Now, ff.fetch) {
		t.Fatal("check")
	}
	res, _ = Candidates(s, app, env)
	if !res.Items[0].Matches {
		t.Fatal("verified app not matching")
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: gh}, env); f.Status != StatusOK || f.Password != "pw" {
		t.Fatalf("%+v", f)
	}
	// Another signing cert (a re-signed fake app) → not verified.
	fake := Caller{Kind: CallerApp, Package: "com.github.android", Certs: []string{hex32(certB)}}
	if f, _ := Fill(s, FillRequest{Caller: fake, ItemID: gh}, env); f.Status != StatusNotVerified {
		t.Fatalf("fake app: %+v", f)
	}
}

func hex32(b [32]byte) string { return strings.ToLower(strings.ReplaceAll(colonHex(b), ":", "")) }

func createOptions(rp, userID string, exclude ...string) json.RawMessage {
	ex := ""
	for i, e := range exclude {
		if i > 0 {
			ex += ","
		}
		ex += `{"id":"` + e + `","type":"public-key"}`
	}
	o := `{"rp":{"id":"` + rp + `","name":"X"},"user":{"id":"` + userID + `","name":"alice","displayName":"Alice"},` +
		`"challenge":"Y2hhbA","pubKeyCredParams":[{"type":"public-key","alg":-7}],"excludeCredentials":[` + ex + `]}`
	b, _ := json.Marshal(o)
	return b
}

// The whole passkey flow, and: no output of any call contains the private key or the
// PRF secret.
func TestPasskeyFlowKeyNeverLeaves(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	gh := addItem(t, s, "GitHub", nil, website("github.com"), user("alice"))
	var outputs [][]byte
	record := func(v any) {
		b, _ := json.Marshal(v)
		outputs = append(outputs, b)
	}

	tr, _, _ := s.Tree()
	rev := vault.Summarize(tr.Record(gh)).Rev
	created, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: createOptions("github.com", "dXNlcg"),
		ItemID: gh, Rev: rev}, env)
	record(created)
	if err != nil || created.Status != StatusOK || created.ItemID != gh || created.RPID != "github.com" {
		t.Fatalf("%+v %v", created, err)
	}
	// Same site + user again → "exists" until the user confirms replace.
	tr, _, _ = s.Tree()
	rev = vault.Summarize(tr.Record(gh)).Rev
	again, _ := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: createOptions("github.com", "dXNlcg"), ItemID: gh, Rev: rev}, env)
	if again.Status != StatusExists {
		t.Fatalf("second passkey: %+v", again)
	}
	// excludeCredentials with our id → excluded.
	ex, _ := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: createOptions("github.com", "b3RoZXI", created.CredentialID), NewItemName: "x"}, env)
	if ex.Status != StatusExcluded {
		t.Fatalf("exclude: %+v", ex)
	}
	// rpId of another site → refused, nothing created.
	bad, _ := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: createOptions("evil.com", "dXNlcg"), NewItemName: "x"}, env)
	if bad.Status != StatusSiteRefused {
		t.Fatalf("other rpId: %+v", bad)
	}
	// New item.
	nw, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: web, Options: createOptions("github.com", "Ym9i"), NewItemName: "github.com"}, env)
	record(nw)
	if err != nil || nw.Status != StatusOK || nw.ItemID == "" {
		t.Fatalf("new item: %+v %v", nw, err)
	}

	list, err := PasskeyList(s, PasskeyListRequest{Caller: web, RPID: "github.com"}, env)
	record(list)
	if err != nil || len(list.Passkeys) != 2 {
		t.Fatalf("list %+v %v", list, err)
	}
	var row PasskeyRow
	for _, p := range list.Passkeys {
		if p.ItemID == gh {
			row = p
		}
	}
	cdh := sha256.Sum256([]byte("client data"))
	got, err := PasskeyGet(s, PasskeyGetRequest{PasskeyListRequest: PasskeyListRequest{Caller: web, RPID: "github.com"},
		ItemID: row.ItemID, FieldID: row.FieldID, ClientDataHash: base64.RawURLEncoding.EncodeToString(cdh[:])}, env)
	record(got)
	if err != nil || got.Status != StatusOK || got.CredentialID != created.CredentialID {
		t.Fatalf("get %+v %v", got, err)
	}
	// The assertion verifies with the public key from registration.
	spki, _ := base64.RawURLEncoding.DecodeString(created.PublicKey)
	pub, _ := x509.ParsePKIXPublicKey(spki)
	auth, _ := base64.RawURLEncoding.DecodeString(got.AuthenticatorData)
	sig, _ := base64.RawURLEncoding.DecodeString(got.Signature)
	digest := sha256.Sum256(append(auth, cdh[:]...))
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("assertion doesn't verify")
	}
	// Last used recorded on the device.
	if b, err := os.ReadFile(env.LastUsed); err != nil || !bytes.Contains(b, []byte(gh+"/"+row.FieldID)) {
		t.Fatalf("last used: %s %v", b, err)
	}
	// A caller of another site can't sign with it.
	evil := Caller{Kind: CallerWeb, Origin: "https://github.com.evil.com"}
	if g, _ := PasskeyGet(s, PasskeyGetRequest{PasskeyListRequest: PasskeyListRequest{Caller: evil, RPID: "github.com"},
		ItemID: row.ItemID, FieldID: row.FieldID, ClientDataHash: base64.RawURLEncoding.EncodeToString(cdh[:])}, env); g.Status != StatusSiteRefused || g.Signature != "" {
		t.Fatalf("evil caller signed: %+v", g)
	}
	// Every other read path of the vault: views, lists, search.
	tr, _, _ = s.Tree()
	items, _ := tr.AllItems()
	for _, r := range items {
		record(vault.Summarize(r))
	}
	record(tr.Search("github"))
	cands, _ := Candidates(s, web, env)
	record(cands)

	// Collect the stored private keys (only the core can read them) and look for them.
	var secrets [][]byte
	for _, r := range items {
		for _, f := range r.Item.Fields {
			if f.Passkey != nil {
				_ = f.UsePasskeyKey(func(k []byte) error {
					secrets = append(secrets, bytes.Clone(k), []byte(base64.StdEncoding.EncodeToString(k)),
						[]byte(base64.RawURLEncoding.EncodeToString(k)))
					p, _ := x509.ParsePKCS8PrivateKey(k)
					d, _ := p.(*ecdsa.PrivateKey).Bytes()
					secrets = append(secrets, d, []byte(base64.RawURLEncoding.EncodeToString(d)))
					return nil
				})
				_ = f.UsePRFSecret(func(k []byte) error {
					secrets = append(secrets, bytes.Clone(k), []byte(base64.StdEncoding.EncodeToString(k)),
						[]byte(base64.RawURLEncoding.EncodeToString(k)))
					return nil
				})
			}
		}
	}
	if len(secrets) != 16 {
		t.Fatalf("expected 2 keys and 2 PRF secrets, got %d secrets", len(secrets))
	}
	for _, out := range outputs {
		for _, sec := range secrets {
			if bytes.Contains(out, sec) {
				t.Fatalf("private key material in an output: %s", out)
			}
		}
	}
}

func TestPasskeyAppNeedsAssetLinks(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	app := Caller{Kind: CallerApp, Package: "com.github.android", Certs: []string{hex32(certA)}}
	r, _ := PasskeyCreate(s, PasskeyCreateRequest{Caller: app, Options: createOptions("github.com", "dXNlcg"), NewItemName: "g"}, env)
	if r.Status != StatusNotVerified {
		t.Fatalf("unverified app got a passkey: %+v", r)
	}
	ff := &fakeFetch{body: links("com.github.android", certA, RelationLoginCreds)}
	AssetLinksCheck(t.Context(), env.AssetLinksCache, "github.com", app.Package, [][]byte{certA[:]}, env.Now, ff.fetch)
	r, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: app, Options: createOptions("github.com", "dXNlcg"), NewItemName: "g"}, env)
	if err != nil || r.Status != StatusOK {
		t.Fatalf("verified app: %+v %v", r, err)
	}
	l, _ := PasskeyList(s, PasskeyListRequest{Caller: Caller{Kind: CallerApp, Package: "com.github.android", Certs: []string{hex32(certB)}}, RPID: "github.com"}, env)
	if l.Status != StatusNotVerified || len(l.Passkeys) != 0 {
		t.Fatalf("other cert listed passkeys: %+v", l)
	}
}

func TestLockedVault(t *testing.T) {
	s := newVault(t)
	s.Lock()
	if _, err := Candidates(s, web, testEnv(t)); vault.CodeOf(err) != vault.CodeLocked {
		t.Fatalf("locked: %v", err)
	}
}
