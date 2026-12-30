package credentials

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func TestIdentities(t *testing.T) {
	s := newVault(t)
	hide := func(f vault.Field) vault.Field {
		f.Hidden = true
		return f
	}
	totp := vault.Field{Kind: vault.FieldTOTP, Label: "2FA",
		TOTP: &vault.TOTPValue{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}}

	empty, err := Identities(s)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(empty); string(b) != `{"logins":[],"passkeys":[]}` {
		t.Fatalf("empty vault: %s", b)
	}

	both := addItem(t, s, "A", nil, website("https://login.github.com/x"), website("github.com"), website("gitlab.com"),
		hide(website("secret-site.com")), user("alice"), pass("s3cret-GH"), totp)
	hidden := addItem(t, s, "B", nil, website("example.com"), hide(user("hidden-name")), pass("s3cret-EX"))
	code := addItem(t, s, "C", nil, website("example.org"), totp)
	addItem(t, s, "No website", nil, user("bob"), pass("s3cret-NW"))
	addItem(t, s, "Nothing to fill", nil, website("example.net"), user("carol"))

	created, err := PasskeyCreate(s, PasskeyCreateRequest{Caller: Caller{Kind: CallerOS, Domain: "login.github.com"},
		RPID: "login.github.com", UserHandle: "dXNlcg", UserName: "alice-key", NewItemName: "Z"}, testEnv(t))
	if err != nil || created.Status != StatusOK {
		t.Fatalf("%+v %v", created, err)
	}

	got, err := Identities(s)
	if err != nil {
		t.Fatal(err)
	}
	want := []LoginIdentity{
		{ItemID: both, Website: "github.com", Username: "alice", HasPassword: true, HasTOTP: true},
		{ItemID: both, Website: "gitlab.com", Username: "alice", HasPassword: true, HasTOTP: true},
		{ItemID: hidden, Website: "example.com", HasPassword: true},
		{ItemID: code, Website: "example.org", HasTOTP: true},
	}
	if !slices.Equal(got.Logins, want) {
		t.Fatalf("logins %+v", got.Logins)
	}
	if len(got.Passkeys) != 1 {
		t.Fatalf("passkeys %+v", got.Passkeys)
	}
	if p := got.Passkeys[0]; p.ItemID != created.ItemID || p.FieldID == "" || p.RPID != "login.github.com" ||
		p.CredentialID != created.CredentialID || p.UserHandle != "dXNlcg" || p.UserName != "alice-key" {
		t.Fatalf("passkey %+v", p)
	}
	out, _ := json.Marshal(got)
	for _, secret := range []string{"s3cret", "JBSWY3DP", "hidden-name", "secret-site"} {
		if strings.Contains(string(out), secret) {
			t.Fatalf("%q in the list: %s", secret, out)
		}
	}

	s.Lock()
	if _, err := Identities(s); vault.CodeOf(err) != vault.CodeLocked {
		t.Fatalf("locked: %v", err)
	}
}
