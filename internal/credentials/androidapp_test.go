package credentials

import (
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func appLinkField(pkg string, sha256, sha512 []string) vault.Field {
	return vault.Field{Kind: vault.FieldAndroidApp, Label: "Android app",
		AndroidApp: &vault.AndroidAppValue{Package: pkg, SHA256: sha256, SHA512: sha512}}
}

func linkOfItem(t *testing.T, it *vault.Item) *vault.AndroidAppValue {
	t.Helper()
	for _, f := range it.Fields {
		if f.AndroidApp != nil {
			return f.AndroidApp
		}
	}
	return nil
}

// An item linked to the app (by SHA-256 or an imported SHA-512) fills there without a
// website, without asset links and without a question; another signer never fills.
func TestFillAppLink(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	app := Caller{Kind: CallerApp, Package: "com.example.mail", Certs: []string{hex32(certA)}}
	h512 := sha512.Sum512([]byte("cert A"))
	app512 := app
	app512.Certs512 = []string{hex.EncodeToString(h512[:])}

	linked := addItem(t, s, "Mail", nil, user("alice"), pass("pw-mail"), appLinkField(app.Package, []string{hex32(certA)}, nil))
	imported := addItem(t, s, "Mail (Google)", nil, user("bob"), pass("pw-google"),
		appLinkField(app.Package, nil, []string{hex.EncodeToString(h512[:])}))
	other := addItem(t, s, "Fake", nil, pass("pw-other"), appLinkField(app.Package, []string{hex32(certB)}, nil))
	plain := addItem(t, s, "Plain", nil, pass("pw-plain"))

	res, err := Candidates(s, app512, env)
	if err != nil || res.Status != StatusOK {
		t.Fatal(res, err)
	}
	rows := map[string]Candidate{}
	for _, c := range res.Items {
		rows[c.ItemID] = c
	}
	if !rows[linked].Matches || !rows[imported].Matches || rows[other].Matches || rows[plain].Matches {
		t.Fatalf("matches %+v", rows)
	}
	if rows[other].Reason != StatusOtherApp || rows[plain].Reason != "" {
		t.Fatalf("reasons %+v", rows)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: linked}, env); f.Status != StatusOK || f.Password != "pw-mail" || f.App != "linked" {
		t.Fatalf("linked: %+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: app512, ItemID: imported}, env); f.Status != StatusOK || f.Password != "pw-google" {
		t.Fatalf("imported sha512: %+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: imported}, env); f.Status != StatusNotVerified || f.App != "pending" {
		t.Fatalf("sha512 link without the caller's sha512: %+v", f)
	}
	// Another signer of this package: refused, even with Fill anyway.
	for _, anyway := range []bool{false, true} {
		if f, _ := Fill(s, FillRequest{Caller: app, ItemID: other, FillAnyway: anyway, RememberApp: anyway}, env); f.Status != StatusOtherApp || f.Password != "" {
			t.Fatalf("other signer: %+v", f)
		}
	}
	// A different package never matches a link.
	stranger := Caller{Kind: CallerApp, Package: "com.example.other", Certs: []string{hex32(certA)}}
	if f, _ := Fill(s, FillRequest{Caller: stranger, ItemID: linked}, env); f.Status != StatusNotVerified {
		t.Fatalf("other package: %+v", f)
	}
}

// A link without certificates (saved from an app Android hid) suggests the item; the first
// fill asks (notVerified, app "pending"), and Fill anyway + remember records the certs.
func TestFillAppPendingLinkIsConfirmed(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	app := Caller{Kind: CallerApp, Package: "com.example.mail", Certs: []string{hex32(certA)}}
	id := addItem(t, s, "Mail", nil, user("alice"), pass("pw"), appLinkField(app.Package, nil, nil))

	res, _ := Candidates(s, app, env)
	if !res.Items[0].Matches || res.Items[0].Reason != "" {
		t.Fatalf("pending link not suggested: %+v", res.Items[0])
	}
	f, _ := Fill(s, FillRequest{Caller: app, ItemID: id}, env)
	if f.Status != StatusNotVerified || f.App != "pending" || f.Password != "" {
		t.Fatalf("pending: %+v", f)
	}
	f, err := Fill(s, FillRequest{Caller: app, ItemID: id, FillAnyway: true, RememberApp: true}, env)
	if err != nil || f.Status != StatusOK || f.Password != "pw" || f.App != "remembered" {
		t.Fatalf("remember: %+v %v", f, err)
	}
	rec, _ := s.Get(id)
	if l := linkOfItem(t, rec.Item); l == nil || len(l.SHA256) != 1 || l.SHA256[0] != hex32(certA) {
		t.Fatalf("certs not recorded: %+v", l)
	}
	if n := countLinks(rec.Item); n != 1 {
		t.Fatalf("%d links, want the pending one confirmed in place", n)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: id}, env); f.Status != StatusOK || f.App != "linked" {
		t.Fatalf("after confirm: %+v", f)
	}
	// Now confirmed for certA: another signer is otherApp.
	fake := Caller{Kind: CallerApp, Package: app.Package, Certs: []string{hex32(certB)}}
	if f, _ := Fill(s, FillRequest{Caller: fake, ItemID: id, FillAnyway: true, RememberApp: true}, env); f.Status != StatusOtherApp {
		t.Fatalf("fake after confirm: %+v", f)
	}
}

// Fill anyway without remember changes nothing; with remember a new link is added.
func TestFillAnywayRememberAddsLink(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	app := Caller{Kind: CallerApp, Package: "com.example.mail", Certs: []string{hex32(certA)}}
	id := addItem(t, s, "Mail", nil, website("example.com"), user("alice"), pass("pw"))

	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: id, FillAnyway: true}, env); f.Status != StatusOK || f.App != "" {
		t.Fatalf("%+v", f)
	}
	rec, _ := s.Get(id)
	if countLinks(rec.Item) != 0 {
		t.Fatal("linked without remember")
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: id, RememberApp: true}, env); f.Status != StatusNotVerified {
		t.Fatalf("remember without fill anyway: %+v", f)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: id, FillAnyway: true, RememberApp: true}, env); f.Status != StatusOK || f.App != "remembered" {
		t.Fatalf("%+v", f)
	}
	rec, _ = s.Get(id)
	if l := linkOfItem(t, rec.Item); l == nil || l.Package != app.Package || len(l.SHA256) != 1 {
		t.Fatalf("link %+v", l)
	}
	if f, _ := Fill(s, FillRequest{Caller: app, ItemID: id}, env); f.Status != StatusOK || f.App != "linked" {
		t.Fatalf("after remember: %+v", f)
	}
}

// App links never apply to web / Apple callers.
func TestAppLinkIgnoredForWeb(t *testing.T) {
	s := newVault(t)
	env := testEnv(t)
	id := addItem(t, s, "Mail", nil, pass("pw"), appLinkField("com.example.mail", []string{hex32(certA)}, nil))
	if f, _ := Fill(s, FillRequest{Caller: Caller{Kind: CallerOS, Domain: "example.com"}, ItemID: id}, env); f.Status != StatusNoWebsite {
		t.Fatalf("%+v", f)
	}
}

func countLinks(it *vault.Item) int {
	n := 0
	for _, f := range it.Fields {
		if f.AndroidApp != nil {
			n++
		}
	}
	return n
}
