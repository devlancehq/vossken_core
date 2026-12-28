package credentials

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Status values for saving a login.
const (
	StatusNew    = "new"    // no saved login for this site or app has this username
	StatusUpdate = "update" // the login is saved with another password, or with none
)

// SaveRequest is a login the user just signed in with. ItemID with Rev updates
// that item's password; NewItemName creates an item. LoginMatches uses neither.
type SaveRequest struct {
	Caller      Caller `json:"caller"` // an app may come without Certs: Android can hide it
	Username    string `json:"username"`
	Password    string `json:"password"`
	ItemID      string `json:"itemId,omitempty"`
	Rev         string `json:"rev,omitempty"`
	NewItemName string `json:"newItemName,omitempty"`
}

// SaveMatchesResult says what saving would do: StatusNew, StatusExists (nothing
// to save) or StatusUpdate, with the logins it is about.
type SaveMatchesResult struct {
	Status string      `json:"status"`
	Site   string      `json:"site,omitempty"`
	Items  []Candidate `json:"items"`
	// With StatusUpdate: the logins have a password, which is lost by an update.
	Replaces bool `json:"replaces,omitempty"`
}

// SaveResult is the outcome of SaveLogin.
type SaveResult struct {
	Status string `json:"status"`
	ItemID string `json:"itemId,omitempty"`
}

// saveTarget checks the caller and returns which items are its logins and the
// field that links a new item to it. A status means that nothing can be saved.
func (r SaveRequest) saveTarget(env Env) (match func(*vault.Item) bool, link vault.Field, site, status string, err error) {
	if r.Password == "" {
		return nil, link, "", "", errBadRequest
	}
	switch r.Caller.Kind {
	case CallerWeb, CallerOS:
		s, ok := r.Caller.webSite()
		if !ok {
			return nil, link, "", StatusSiteRefused, nil
		}
		link = vault.Field{Kind: vault.FieldURL, Label: "Website", Value: "https://" + s.Host}
		return func(it *vault.Item) bool { return MatchesDomain(it, s.Domain) }, link, s.Domain, "", nil
	case CallerApp:
		if !validPackage(r.Caller.Package) || (len(r.Caller.Certs) > 0 && r.Caller.certs256() == nil) {
			return nil, link, "", "", errBadCaller
		}
		link = vault.Field{Kind: vault.FieldAndroidApp, Label: "Android app", AndroidApp: &vault.AndroidAppValue{
			Package: r.Caller.Package, SHA256: r.Caller.certs256(), SHA512: r.Caller.certs512()}}
		return func(it *vault.Item) bool {
			l := r.Caller.linkOf(it)
			if l.linked || (l.pending != nil && !l.otherApp) {
				return true
			}
			return slices.ContainsFunc(WebsiteSites(it), func(s Site) bool {
				return r.Caller.appAllowedFor(env, s.Domain)
			})
		}, link, "", "", nil
	}
	return nil, link, "", "", errBadCaller
}

func sameUsername(it *vault.Item, username string) bool {
	f, _, _ := FillFields(it)
	username = strings.TrimSpace(username)
	return f != nil && username != "" && strings.EqualFold(strings.TrimSpace(f.Value), username)
}

func samePassword(it *vault.Item, password string) bool {
	_, f, _ := FillFields(it)
	return f != nil && f.Value == password
}

func hasPassword(it *vault.Item) bool {
	_, f, _ := FillFields(it)
	return f != nil && f.Value != ""
}

// LoginMatches finds the saved logins that a new sign-in is about.
func LoginMatches(s *store.Store, r SaveRequest, env Env) (SaveMatchesResult, error) {
	match, _, site, status, err := r.saveTarget(env)
	if err != nil || status != "" {
		return SaveMatchesResult{Status: status, Items: []Candidate{}}, err
	}
	t, _, err := s.Tree()
	if err != nil {
		return SaveMatchesResult{}, err
	}
	find := func(is func(*vault.Item) bool) []Candidate {
		all := List(t, func(it *vault.Item) bool { return match(it) && is(it) }, func(*vault.Item) string { return "" })
		return slices.DeleteFunc(all, func(c Candidate) bool { return !c.Matches })
	}
	// Without a username, the same password still means that nothing is new.
	unnamed := strings.TrimSpace(r.Username) == ""
	if same := find(func(it *vault.Item) bool {
		return samePassword(it, r.Password) && (unnamed || sameUsername(it, r.Username))
	}); len(same) > 0 {
		return SaveMatchesResult{Status: StatusExists, Site: site, Items: same}, nil
	}
	// An item without a password, such as one with only a passkey, counts only
	// if there is no other.
	for _, replaces := range []bool{true, false} {
		if old := find(func(it *vault.Item) bool {
			return sameUsername(it, r.Username) && hasPassword(it) == replaces
		}); len(old) > 0 {
			return SaveMatchesResult{Status: StatusUpdate, Site: site, Items: old, Replaces: replaces}, nil
		}
	}
	return SaveMatchesResult{Status: StatusNew, Site: site, Items: []Candidate{}}, nil
}

// SaveLogin saves a login as the user chose. An update changes only the
// password, and only in an item that LoginMatches finds for this sign-in.
func SaveLogin(s *store.Store, r SaveRequest, env Env) (SaveResult, error) {
	match, link, _, status, err := r.saveTarget(env)
	if err != nil || status != "" {
		return SaveResult{Status: status}, err
	}
	switch {
	case r.ItemID != "" && r.NewItemName == "":
		err := s.UpdateItem(r.ItemID, r.Rev, func(it *vault.Item) (vault.Item, error) {
			if !match(it) || !sameUsername(it, r.Username) {
				return vault.Item{}, errBadRequest
			}
			return withPassword(it, r.Password), nil
		})
		if err != nil {
			return SaveResult{}, err
		}
		return SaveResult{Status: StatusOK, ItemID: r.ItemID}, nil
	case r.ItemID == "" && r.NewItemName != "":
		var fields []vault.Field
		if name := strings.TrimSpace(r.Username); name != "" {
			fields = append(fields, vault.Field{Kind: vault.FieldUsername, Label: "Username", Value: name})
		}
		fields = append(fields, vault.Field{Kind: vault.FieldPassword, Label: "Password", Value: r.Password}, link)
		id, err := s.AddItem(vault.Item{Name: r.NewItemName, Fields: fields})
		if err != nil {
			return SaveResult{}, err
		}
		if link.AndroidApp != nil && !link.AndroidApp.Confirmed() && env.SavedLinks != "" {
			_ = recordSavedLink(env.SavedLinks, id, env.Now) // best effort: without it the first fill isn't pre-ticked
		}
		return SaveResult{Status: StatusOK, ItemID: id}, nil
	}
	return SaveResult{}, errBadRequest
}

// withPassword returns the item's editable content with the filled password
// replaced, or added if there is none. Read-only fields stay as they are.
func withPassword(it *vault.Item, password string) vault.Item {
	out := vault.Item{Name: it.Name, FolderID: it.FolderID}
	done := false
	for _, f := range it.Fields {
		if f.IsReadOnly() {
			continue
		}
		if f.Kind == vault.FieldPassword && !done {
			f.Value, done = password, true
		}
		out.Fields = append(out.Fields, f)
	}
	if !done {
		out.Fields = append(out.Fields, vault.Field{Kind: vault.FieldPassword, Label: "Password", Value: password})
	}
	return out
}

// savedLinksFile lists items whose app link was saved on this device before
// Android showed the app's certificates. It stays on this device.
type savedLinksFile struct {
	Format int              `json:"format"`
	Items  map[string]int64 `json:"items"`
}

func readSavedLinks(path string) savedLinksFile {
	f := savedLinksFile{Format: 1, Items: map[string]int64{}}
	b, err := readSmall(path, maxCacheBytes)
	if err != nil {
		return f
	}
	var old savedLinksFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&old) != nil || old.Format != 1 || old.Items == nil || len(old.Items) >= 10000 {
		return f // a broken file is replaced
	}
	return old
}

func recordSavedLink(path, itemID string, now time.Time) error {
	f := readSavedLinks(path)
	f.Items[itemID] = now.UnixMilli()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

// savedHere reports whether this device saved the item's app link.
func savedHere(env Env, itemID string) bool {
	if env.SavedLinks == "" {
		return false
	}
	_, ok := readSavedLinks(env.SavedLinks).Items[itemID]
	return ok
}
