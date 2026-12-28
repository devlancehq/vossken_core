package credentials

import (
	"path/filepath"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

func matches(t *testing.T, s *store.Store, r SaveRequest, env Env) SaveMatchesResult {
	t.Helper()
	res, err := LoginMatches(s, r, env)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestSaveLoginWeb(t *testing.T) {
	s, env := newVault(t), testEnv(t)
	req := SaveRequest{Caller: web, Username: "alice", Password: "one"}
	if m := matches(t, s, req, env); m.Status != StatusNew || m.Site != "github.com" || len(m.Items) != 0 {
		t.Fatalf("%+v", m)
	}
	req.NewItemName = "GitHub"
	saved, err := SaveLogin(s, req, env)
	if err != nil || saved.Status != StatusOK {
		t.Fatal(saved, err)
	}
	req.NewItemName = ""
	f, err := Fill(s, FillRequest{Caller: web, ItemID: saved.ItemID}, env)
	if err != nil || f.Username != "alice" || f.Password != "one" {
		t.Fatalf("%+v %v", f, err)
	}
	if m := matches(t, s, req, env); m.Status != StatusExists || len(m.Items) != 1 {
		t.Fatalf("same login: %+v", m)
	}
	// Without a username only the same password is known.
	if m := matches(t, s, SaveRequest{Caller: web, Password: "one"}, env); m.Status != StatusExists {
		t.Fatalf("same password: %+v", m)
	}
	for _, r := range []SaveRequest{
		{Caller: web, Password: "two"},
		{Caller: web, Username: "bob", Password: "one"},
		{Caller: Caller{Kind: CallerWeb, Origin: "https://example.com"}, Username: "alice", Password: "one"},
	} {
		if m := matches(t, s, r, env); m.Status != StatusNew {
			t.Fatalf("%+v: %+v", r, m)
		}
	}
	if m := matches(t, s, SaveRequest{Caller: Caller{Kind: CallerWeb, Origin: "http://github.com"}, Password: "x"}, env); m.Status != StatusSiteRefused {
		t.Fatalf("http: %+v", m)
	}
}

func TestSaveLoginUpdatesOnlyThePassword(t *testing.T) {
	s, env := newVault(t), testEnv(t)
	folder, err := s.AddFolder("Work", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := addItem(t, s, "GitHub", &folder, website("github.com"), user("Alice"), pass("old"), pass("second"),
		appLinkField("com.example.mail", []string{hex32(certA)}, nil))
	addItem(t, s, "Other", nil, website("example.com"), user("alice"), pass("old"))
	addItem(t, s, "No password", nil, website("github.com"), user("alice"))
	before, err := s.Get(id)
	if err != nil {
		t.Fatal(err)
	}
	req := SaveRequest{Caller: web, Username: " alice ", Password: "new"}
	m := matches(t, s, req, env)
	if m.Status != StatusUpdate || !m.Replaces || len(m.Items) != 1 || m.Items[0].ItemID != id {
		t.Fatalf("%+v", m)
	}
	req.ItemID, req.Rev = id, m.Items[0].Rev
	if res, err := SaveLogin(s, req, env); err != nil || res.Status != StatusOK {
		t.Fatal(res, err)
	}
	after, err := s.Get(id)
	if err != nil || after.Item.Name != "GitHub" || after.Item.FolderID == nil || *after.Item.FolderID != folder ||
		len(after.Item.Fields) != len(before.Item.Fields) {
		t.Fatalf("%+v %v", after, err)
	}
	for i, f := range after.Item.Fields {
		b := before.Item.Fields[i]
		want := b.Value
		if i == 2 {
			want = "new"
		}
		if f.ID != b.ID || f.Kind != b.Kind || f.Value != want {
			t.Fatalf("field %d: %+v, was %+v", i, f, b)
		}
	}
	// The old revision is refused.
	if _, err := SaveLogin(s, req, env); vault.CodeOf(err) != vault.CodeConflict {
		t.Fatalf("stale: %v", err)
	}
}

func TestSaveLoginRefusesAnotherItem(t *testing.T) {
	s, env := newVault(t), testEnv(t)
	addItem(t, s, "Other site", nil, website("example.com"), user("alice"), pass("old"))
	addItem(t, s, "Other user", nil, website("github.com"), user("bob"), pass("old"))
	tree, _, err := s.Tree()
	if err != nil {
		t.Fatal(err)
	}
	recs, _ := tree.AllItems()
	for _, rec := range recs {
		r := SaveRequest{Caller: web, Username: "alice", Password: "new", ItemID: rec.Meta.ID, Rev: vault.Rev(rec)}
		if _, err := SaveLogin(s, r, env); vault.CodeOf(err) != vault.CodeInvalidArgument {
			t.Fatalf("%s: %v", rec.Item.Name, err)
		}
	}
	for _, r := range []SaveRequest{
		{Caller: web, Username: "alice", NewItemName: "X"},
		{Caller: web, Username: "alice", Password: "x"},
		{Caller: web, Password: "x", ItemID: "a", NewItemName: "X"},
		{Caller: Caller{Kind: CallerApp, Package: "bad"}, Password: "x", NewItemName: "X"},
		{Caller: Caller{Kind: CallerApp, Package: "com.example.mail", Certs: []string{"zz"}}, Password: "x", NewItemName: "X"},
	} {
		if _, err := SaveLogin(s, r, env); vault.CodeOf(err) != vault.CodeInvalidArgument {
			t.Fatalf("%+v: %v", r, err)
		}
	}
}

func TestSaveLoginAddsMissingPassword(t *testing.T) {
	s, env := newVault(t), testEnv(t)
	id := addItem(t, s, "GitHub", nil, website("github.com"), user("alice"))
	req := SaveRequest{Caller: web, Username: "alice", Password: "new"}
	m := matches(t, s, req, env)
	if m.Status != StatusUpdate || m.Replaces {
		t.Fatalf("%+v", m)
	}
	req.ItemID, req.Rev = id, m.Items[0].Rev
	if _, err := SaveLogin(s, req, env); err != nil {
		t.Fatal(err)
	}
	if f, err := Fill(s, FillRequest{Caller: web, ItemID: id}, env); err != nil || f.Password != "new" {
		t.Fatalf("%+v %v", f, err)
	}
}

func TestSaveLoginFromApp(t *testing.T) {
	app := Caller{Kind: CallerApp, Package: "com.example.mail", Certs: []string{hex32(certA)}}
	hidden := Caller{Kind: CallerApp, Package: app.Package}
	for name, tc := range map[string]struct {
		saver   Caller
		pending bool
	}{"known signature": {app, false}, "hidden signature": {hidden, true}} {
		t.Run(name, func(t *testing.T) {
			s, env := newVault(t), testEnv(t)
			env.SavedLinks = filepath.Join(t.TempDir(), "links.json")
			res, err := SaveLogin(s, SaveRequest{Caller: tc.saver, Username: "alice", Password: "pw", NewItemName: "Mail"}, env)
			if err != nil {
				t.Fatal(err)
			}
			f, err := Fill(s, FillRequest{Caller: app, ItemID: res.ItemID}, env)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.pending {
				if f.Status != StatusOK || f.App != "linked" {
					t.Fatalf("%+v", f)
				}
				return
			}
			if f.Status != StatusNotVerified || f.App != "pending" || !f.SavedHere {
				t.Fatalf("%+v", f)
			}
			// On another device the link isn't known to come from there.
			env.SavedLinks = filepath.Join(t.TempDir(), "none.json")
			if f, _ := Fill(s, FillRequest{Caller: app, ItemID: res.ItemID}, env); f.App != "pending" || f.SavedHere {
				t.Fatalf("%+v", f)
			}
			if m := matches(t, s, SaveRequest{Caller: hidden, Username: "alice", Password: "new"}, env); m.Status != StatusUpdate {
				t.Fatalf("%+v", m)
			}
		})
	}
	// An item linked to another signer isn't this app's login.
	s, env := newVault(t), testEnv(t)
	addItem(t, s, "Mail", nil, user("alice"), pass("pw"), appLinkField(app.Package, []string{hex32(certB)}, nil))
	if m := matches(t, s, SaveRequest{Caller: app, Username: "alice", Password: "new"}, env); m.Status != StatusNew {
		t.Fatalf("%+v", m)
	}
}
