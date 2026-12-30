package credentials

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/passkey"
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// Caller kinds, and who checked the caller before it reaches the core:
//   - web: an Android privileged browser (allowlist checked in Kotlin); Origin is the page.
//   - app: an Android app; Package and Certs come from Android's caller info. The
//     core checks the item's Android app links and the asset-links cache.
//   - os: Apple; the OS checked associated domains. Domain is the service host. It
//     is empty if the OS didn't name one: the user can then only "Fill anyway".
const (
	CallerWeb = "web"
	CallerApp = "app"
	CallerOS  = "os"
)

// Caller is who asks.
type Caller struct {
	Kind    string   `json:"kind"`
	Origin  string   `json:"origin,omitempty"`
	Package string   `json:"package,omitempty"`
	Certs   []string `json:"certs,omitempty"`
	// SHA-512 of the same certificates (lowercase hex), optional
	Certs512 []string `json:"certs512,omitempty"`
	Domain   string   `json:"domain,omitempty"`
}

// Status values: expected outcomes, not errors.
const (
	StatusOK           = "ok"
	StatusSiteRefused  = "siteRefused"  // http, IP, localhost, public suffix or bad origin
	StatusNotVerified  = "notVerified"  // app without a matching asset-links statement, or an unnamed caller
	StatusOtherSite    = "otherSite"    // the item's Website isn't this site
	StatusOtherApp     = "otherApp"     // the item is linked to another signer of this package
	StatusNoWebsite    = "noWebsite"    // the item has no Website field to check
	StatusExcluded     = "excluded"     // the site already has a passkey from this vault
	StatusExists       = "exists"       // the item already has a passkey for this site and user
	StatusNotSupported = "notSupported" // the site doesn't accept ES256
	StatusNoCredential = "noCredential" //nolint:gosec // G101: a status name, not a credential
)

// Env is what the provider calls need besides the store.
type Env struct {
	AssetLinksCache string // device-only file next to settings.json
	LastUsed        string // passkey "last used" file ("" = don't record)
	SavedLinks      string // items whose app link was saved here unconfirmed ("" = don't record)
	Now             time.Time
}

// webSite resolves a web or os caller to its site.
func (c Caller) webSite() (Site, bool) {
	switch c.Kind {
	case CallerWeb:
		s, err := ParseWebOrigin(c.Origin)
		return s, err == nil
	case CallerOS:
		s, err := SiteOf(c.Domain)
		return s, err == nil
	}
	return Site{}, false
}

// unnamed reports that the OS didn't say which site or app asks.
func (c Caller) unnamed() bool { return c.Kind == CallerOS && c.Domain == "" }

func (c Caller) certs() ([][]byte, bool) {
	if c.Kind != CallerApp || !validPackage(c.Package) || len(c.Certs) == 0 || len(c.Certs) > maxFingerprints {
		return nil, false
	}
	out := make([][]byte, 0, len(c.Certs))
	for _, h := range c.Certs {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return nil, false
		}
		out = append(out, b)
	}
	return out, true
}

// certs512 returns Certs512 if well formed, else none.
func (c Caller) certs512() []string {
	if len(c.Certs512) > maxFingerprints {
		return nil
	}
	for _, h := range c.Certs512 {
		if b, err := hex.DecodeString(h); err != nil || len(b) != 64 || hex.EncodeToString(b) != h {
			return nil
		}
	}
	return c.Certs512
}

// certs256 returns Certs as lowercase hex.
func (c Caller) certs256() []string {
	b, ok := c.certs()
	if !ok {
		return nil
	}
	out := make([]string, len(b))
	for i, x := range b {
		out[i] = hex.EncodeToString(x)
	}
	return out
}

// appLink says how the item's Android app links relate to the caller:
//   - linked: a link with this package and a matching certificate;
//   - pending: a link with this package and no certificate to compare yet;
//   - otherApp: only links with this package and other certificates (never filled).
type appLink struct {
	linked   bool
	pending  *vault.Field
	otherApp bool
}

func (c Caller) linkOf(it *vault.Item) appLink {
	var l appLink
	sha256, sha512 := c.certs256(), c.certs512()
	for i := range it.Fields {
		f := &it.Fields[i]
		a := f.AndroidApp
		if a == nil || a.Package != c.Package {
			continue
		}
		// A link imported with only SHA-512 can't be compared with a caller that sent
		// none, so it counts as unconfirmed.
		comparable := (len(a.SHA256) > 0 && len(sha256) > 0) || (len(a.SHA512) > 0 && len(sha512) > 0)
		switch {
		case a.Matches(c.Package, sha256, sha512):
			l.linked = true
		case !comparable:
			if l.pending == nil {
				l.pending = f
			}
		default:
			l.otherApp = true
		}
	}
	return l
}

// appAllowedFor reports whether the app may use host's logins (fresh cache only).
func (c Caller) appAllowedFor(env Env, host string) bool {
	certs, ok := c.certs()
	return ok && AssetLinksCached(env.AssetLinksCache, host, c.Package, certs, env.Now)
}

// Logins

// CandidatesResult is the provider's list of logins.
type CandidatesResult struct {
	Status string      `json:"status"`
	Site   string      `json:"site,omitempty"` // web / os: the registrable domain shown as the title
	Items  []Candidate `json:"items"`
}

// Candidates lists every item, matching ones first.
//   - web / os: matching = a Website field with the page's domain. Others are
//     listed with a reason so the app can show them disabled. Without a domain from
//     the OS nothing matches and every item can be picked ("Fill anyway").
//   - app: matching = an Android app link for this app, or a Website whose cached
//     asset links allow the app. Others can be picked ("Fill anyway"), except items
//     linked only to another signer (otherApp).
func Candidates(s *store.Store, c Caller, env Env) (CandidatesResult, error) {
	t, _, err := s.Tree()
	if err != nil {
		return CandidatesResult{}, err
	}
	switch c.Kind {
	case CallerWeb, CallerOS:
		if c.unnamed() {
			items := List(t, func(*vault.Item) bool { return false }, func(*vault.Item) string { return "" })
			return CandidatesResult{Status: StatusOK, Items: nonNil(items)}, nil
		}
		site, ok := c.webSite()
		if !ok {
			return CandidatesResult{Status: StatusSiteRefused, Items: []Candidate{}}, nil
		}
		match := func(it *vault.Item) bool { return MatchesDomain(it, site.Domain) }
		usable := func(it *vault.Item) string {
			switch {
			case len(WebsiteSites(it)) == 0:
				return StatusNoWebsite
			case !match(it):
				return StatusOtherSite
			}
			return ""
		}
		return CandidatesResult{Status: StatusOK, Site: site.Domain, Items: nonNil(List(t, match, usable))}, nil
	case CallerApp:
		if _, ok := c.certs(); !ok {
			return CandidatesResult{Status: StatusNotVerified, Items: []Candidate{}}, nil
		}
		verified := func(it *vault.Item) bool {
			for _, ws := range WebsiteSites(it) {
				if c.appAllowedFor(env, ws.Domain) {
					return true
				}
			}
			return false
		}
		match := func(it *vault.Item) bool {
			l := c.linkOf(it)
			return l.linked || (l.pending != nil && !l.otherApp) || verified(it)
		}
		usable := func(it *vault.Item) string {
			if l := c.linkOf(it); l.otherApp && !l.linked && !verified(it) {
				return StatusOtherApp
			}
			return ""
		}
		return CandidatesResult{Status: StatusOK, Items: nonNil(List(t, match, usable))}, nil
	}
	return CandidatesResult{}, errBadCaller
}

func nonNil(c []Candidate) []Candidate {
	if c == nil {
		return []Candidate{}
	}
	return c
}

var errBadCaller = &vault.Error{Code: vault.CodeInvalidArgument, Msg: "Invalid caller"}

// FillRequest is one fill of one item.
type FillRequest struct {
	Caller     Caller `json:"caller"`
	ItemID     string `json:"itemId"`
	WantTOTP   bool   `json:"wantTotp"`   // the OS marked a one-time-code field
	FillAnyway bool   `json:"fillAnyway"` // unverified app or unnamed caller, the user chose "Fill anyway"
	// RememberApp (with FillAnyway) also links the app to the item, so later fills
	// need no question.
	RememberApp bool `json:"rememberApp"`
}

// FillResult holds the values for this one fill. Known limit: Go and JSON
// strings can't be wiped; the native side drops them after use.
type FillResult struct {
	Status   string `json:"status"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	TOTP     string `json:"totp,omitempty"`
	Domain   string `json:"domain,omitempty"` // app: the domain that verified (or the item's first, for Fill anyway)
	// App: "linked" (an app link verified the app), "pending" (Fill anyway for an
	// unconfirmed link) or "remembered" (linked by this fill).
	App string `json:"app,omitempty"`
	// With "pending": this device saved the link, so the app is most likely the
	// one the login came from.
	SavedHere bool `json:"savedHere,omitempty"`
}

// Fill checks the item against the caller again (a hand-picked item doesn't skip
// the rules) and only then reads the hidden values.
func Fill(s *store.Store, r FillRequest, env Env) (FillResult, error) {
	rec, err := s.Get(r.ItemID)
	if err != nil {
		return FillResult{}, err
	}
	if rec.Kind != vault.RecordItem {
		return FillResult{}, vault.ErrNotFound
	}
	it := rec.Item
	sites := WebsiteSites(it)
	out := FillResult{Status: StatusOK}
	switch r.Caller.Kind {
	case CallerWeb, CallerOS:
		site, ok := r.Caller.webSite()
		switch {
		case r.Caller.unnamed():
			if !r.FillAnyway {
				res := FillResult{Status: StatusNotVerified}
				if len(sites) > 0 {
					res.Domain = sites[0].Domain
				}
				return res, nil
			}
		case !ok:
			return FillResult{Status: StatusSiteRefused}, nil
		case len(sites) == 0:
			return FillResult{Status: StatusNoWebsite}, nil
		case !MatchesDomain(it, site.Domain):
			return FillResult{Status: StatusOtherSite}, nil
		}
	case CallerApp:
		if _, ok := r.Caller.certs(); !ok {
			return FillResult{}, errBadCaller
		}
		link := r.Caller.linkOf(it)
		verified := ""
		for _, ws := range sites {
			if r.Caller.appAllowedFor(env, ws.Domain) {
				verified = ws.Domain
				break
			}
		}
		first := ""
		if len(sites) > 0 {
			first = sites[0].Domain
		}
		switch {
		case link.linked:
			out.Domain, out.App = verified, "linked"
		case verified != "":
			out.Domain = verified
		case link.otherApp:
			return FillResult{Status: StatusOtherApp, Domain: first}, nil
		case !r.FillAnyway:
			res := FillResult{Status: StatusNotVerified, Domain: first}
			if link.pending != nil {
				res.App, res.SavedHere = "pending", savedHere(env, r.ItemID)
			}
			return res, nil
		default:
			out.Domain = first
			if r.RememberApp {
				if err := rememberApp(s, rec, link.pending, r.Caller); err != nil {
					return FillResult{}, err
				}
				out.App = "remembered"
			}
		}
	default:
		return FillResult{}, errBadCaller
	}
	user, pass, totp := FillFields(it)
	if user != nil {
		out.Username = user.Value
	}
	if pass != nil {
		out.Password = pass.Value
	}
	if r.WantTOTP && totp != nil {
		code, _, err := totp.TOTP.Code(env.Now)
		if err != nil {
			return FillResult{}, err
		}
		out.TOTP = code
	}
	return out, nil
}

// rememberApp links the app to the item after "Fill anyway": the pending link
// gets the caller's certificates, or a new link is added.
func rememberApp(s *store.Store, rec *vault.Record, pending *vault.Field, c Caller) error {
	sha256, sha512 := c.certs256(), c.certs512()
	if pending != nil {
		nf, err := pending.WithAppCerts(sha256, sha512)
		if err != nil {
			return err
		}
		return s.ReplaceField(rec.Meta.ID, vault.Rev(rec), nf)
	}
	nf, err := vault.NewAndroidAppField("", vault.AndroidAppValue{Package: c.Package, SHA256: sha256, SHA512: sha512})
	if err != nil {
		return err
	}
	return s.AddFieldToItem(rec.Meta.ID, vault.Rev(rec), nf)
}

// Passkeys

// rpFor checks the rpId against the caller. Apps need a fresh positive
// asset-links entry: passkeys are never made or used for an unverified app.
func rpFor(c Caller, rpID string, env Env) (string, string) {
	switch c.Kind {
	case CallerWeb:
		site, err := ParseWebOrigin(c.Origin)
		if err != nil {
			return "", StatusSiteRefused
		}
		if rpID == "" {
			rpID = site.Host
		}
		rp, err := ASCIIHost(rpID)
		if err != nil || RPIDAllowed(rp, site) != nil {
			return "", StatusSiteRefused
		}
		return rp, ""
	case CallerOS:
		if rpID == "" {
			rpID = c.Domain
		}
		rp, err := SiteOf(rpID)
		if err != nil {
			return "", StatusSiteRefused
		}
		return rp.Host, ""
	case CallerApp:
		rp, err := SiteOf(rpID)
		if err != nil {
			return "", StatusSiteRefused
		}
		if !c.appAllowedFor(env, rp.Host) {
			return "", StatusNotVerified
		}
		return rp.Host, ""
	}
	return "", StatusSiteRefused
}

// PasskeyCreateRequest holds Options (Android's JSON) or the typed fields (Apple).
type PasskeyCreateRequest struct {
	Caller          Caller          `json:"caller"`
	Options         json.RawMessage `json:"options,omitempty"` // PublicKeyCredentialCreationOptionsJSON, as a JSON string
	RPID            string          `json:"rpId,omitempty"`
	UserHandle      string          `json:"userHandle,omitempty"` // base64url
	UserName        string          `json:"userName,omitempty"`
	UserDisplayName string          `json:"userDisplayName,omitempty"`
	Exclude         []string        `json:"exclude,omitempty"` // base64url credential IDs
	PRF             json.RawMessage `json:"prf,omitempty"`     // as in WebAuthn: {"eval":{"first","second"}}, base64url, not hashed
	// Where to save: ItemID + Rev for an existing item, or NewItemName for a new one.
	ItemID      string `json:"itemId,omitempty"`
	Rev         string `json:"rev,omitempty"`
	NewItemName string `json:"newItemName,omitempty"`
	Replace     bool   `json:"replace,omitempty"`
}

// PasskeyCreateResult is the public registration data; the private key stays in the item.
type PasskeyCreateResult struct {
	Status            string             `json:"status"`
	ItemID            string             `json:"itemId,omitempty"`
	RPID              string             `json:"rpId,omitempty"`
	CredentialID      string             `json:"credentialId,omitempty"`      // base64url
	AttestationObject string             `json:"attestationObject,omitempty"` // base64url
	AuthenticatorData string             `json:"authenticatorData,omitempty"` // base64url
	PublicKey         string             `json:"publicKey,omitempty"`         // SPKI, base64url
	ResponseJSON      string             `json:"responseJson,omitempty"`      // Android RegistrationResponseJSON
	PRF               *passkey.PRFResult `json:"prf,omitempty"`               // only if the site asked for it
	HasPRF            bool               `json:"hasPrf,omitempty"`            // exists: the passkey to replace can make keys, which would be lost
}

func (r PasskeyCreateRequest) parse() (*passkey.CreateRequest, string, error) {
	if len(r.Options) > 0 {
		var opts string
		if json.Unmarshal(r.Options, &opts) != nil {
			return nil, "", errBadRequest
		}
		cr, err := passkey.ParseCreationOptions([]byte(opts))
		switch {
		case errors.Is(err, passkey.ErrNotSupported):
			return nil, StatusNotSupported, nil
		case err != nil:
			return nil, "", errBadRequest
		}
		return cr, "", nil
	}
	uh, err := base64.RawURLEncoding.DecodeString(r.UserHandle)
	if err != nil || len(uh) == 0 || len(uh) > 64 {
		return nil, "", errBadRequest
	}
	cr := &passkey.CreateRequest{RPID: r.RPID, UserHandle: uh, UserName: r.UserName, UserDisplayName: r.UserDisplayName}
	for _, e := range r.Exclude {
		id, err := base64.RawURLEncoding.DecodeString(e)
		if err != nil || len(id) == 0 {
			return nil, "", errBadRequest
		}
		cr.ExcludeCredentials = append(cr.ExcludeCredentials, id)
	}
	if cr.PRF, err = passkey.ParsePRF(r.PRF, true); err != nil {
		return nil, "", errBadRequest
	}
	return cr, "", nil
}

var errBadRequest = &vault.Error{Code: vault.CodeInvalidArgument, Msg: "Invalid request"}

// allPasskeys calls fn for every passkey field of every readable item.
func allPasskeys(s *store.Store, fn func(r *vault.Record, f *vault.Field)) error {
	t, _, err := s.Tree()
	if err != nil {
		return err
	}
	recs, _ := t.AllItems()
	for _, r := range recs {
		for i := range r.Item.Fields {
			if f := &r.Item.Fields[i]; f.Passkey != nil {
				fn(r, f)
			}
		}
	}
	return nil
}

// PasskeyCreate makes a passkey and saves it into an item in one transaction.
// Call only after user verification in the sheet.
func PasskeyCreate(s *store.Store, r PasskeyCreateRequest, env Env) (PasskeyCreateResult, error) {
	cr, status, err := r.parse()
	if err != nil || status != "" {
		return PasskeyCreateResult{Status: status}, err
	}
	if cr.RPID == "" {
		cr.RPID = r.RPID
	}
	rp, status := rpFor(r.Caller, cr.RPID, env)
	if status != "" {
		return PasskeyCreateResult{Status: status}, nil
	}
	// excludeCredentials: the site already has one of our passkeys for this account.
	excluded := false
	if len(cr.ExcludeCredentials) > 0 {
		if err := allPasskeys(s, func(_ *vault.Record, f *vault.Field) {
			for _, id := range cr.ExcludeCredentials {
				if f.Passkey.RPID == rp && f.Passkey.CredentialID == base64.RawURLEncoding.EncodeToString(id) {
					excluded = true
				}
			}
		}); err != nil {
			return PasskeyCreateResult{}, err
		}
	}
	if excluded {
		return PasskeyCreateResult{Status: StatusExcluded}, nil
	}
	created, err := passkey.Create(rp)
	if err != nil {
		return PasskeyCreateResult{}, err
	}
	defer crypto.Wipe(created.PrivateKey)
	// Every new passkey gets a PRF secret, asked for or not: it can't be added later,
	// because two devices could add different ones.
	prfSecret := passkey.NewPRFSecret()
	defer crypto.Wipe(prfSecret)
	var prf *passkey.PRFResult
	if cr.PRF != nil {
		enabled := true
		prf = &passkey.PRFResult{Enabled: &enabled}
		if cr.PRF.Eval != nil {
			if prf.Results, err = passkey.EvalPRF(prfSecret, cr.PRF.Eval); err != nil {
				return PasskeyCreateResult{}, err
			}
		}
	}
	field, err := vault.NewPasskeyField("Passkey", vault.NewPasskey{
		CredentialID: created.CredentialID, RPID: rp, UserHandle: cr.UserHandle,
		UserName: cr.UserName, UserDisplayName: cr.UserDisplayName, PrivateKey: created.PrivateKey,
		PRFSecret: prfSecret,
	})
	if err != nil {
		return PasskeyCreateResult{}, err
	}
	itemID := r.ItemID
	switch {
	case r.ItemID != "" && r.NewItemName == "":
		err = s.AddPasskeyToItem(r.ItemID, r.Rev, field, r.Replace)
		if errors.Is(err, vault.ErrPasskeyExists) {
			hasPRF, err := replacesPRF(s, r.ItemID, rp, passkey.EncodeID(cr.UserHandle))
			return PasskeyCreateResult{Status: StatusExists, HasPRF: hasPRF}, err
		}
	case r.ItemID == "" && r.NewItemName != "":
		fields := []vault.Field{{Kind: vault.FieldURL, Label: "Website", Value: "https://" + rp}}
		if cr.UserName != "" {
			fields = append(fields, vault.Field{Kind: vault.FieldUsername, Label: "Username", Value: cr.UserName})
		}
		itemID, err = s.AddItemWithPasskey(vault.Item{Name: r.NewItemName, Fields: fields}, field)
	default:
		return PasskeyCreateResult{}, errBadRequest
	}
	if err != nil {
		return PasskeyCreateResult{}, err
	}
	resp, err := passkey.RegistrationResponseJSON(created, prf)
	if err != nil {
		return PasskeyCreateResult{}, err
	}
	return PasskeyCreateResult{
		Status: StatusOK, ItemID: itemID, RPID: rp,
		CredentialID:      passkey.EncodeID(created.CredentialID),
		AttestationObject: passkey.EncodeID(created.AttestationObject),
		AuthenticatorData: passkey.EncodeID(created.AuthenticatorData),
		PublicKey:         passkey.EncodeID(created.PublicKeySPKI),
		ResponseJSON:      string(resp),
		PRF:               prf,
	}, nil
}

// PasskeyListRequest asks which passkeys can sign in here.
type PasskeyListRequest struct {
	Caller  Caller          `json:"caller"`
	Options json.RawMessage `json:"options,omitempty"` // PublicKeyCredentialRequestOptionsJSON, as a JSON string
	RPID    string          `json:"rpId,omitempty"`
	Allow   []string        `json:"allow,omitempty"` // base64url credential IDs; empty = any for the rpId
}

// replacesPRF reports whether the item's passkey for this site and user has a PRF secret.
func replacesPRF(s *store.Store, itemID, rpID, userHandle string) (bool, error) {
	rec, err := s.Get(itemID)
	if err != nil {
		return false, err
	}
	for _, f := range rec.Item.Fields {
		if p := f.Passkey; p != nil && p.RPID == rpID && p.UserHandle == userHandle && p.HasPRF {
			return true, nil
		}
	}
	return false, nil
}

// PasskeyRow is one passkey offered for sign-in (no key material).
type PasskeyRow struct {
	ItemID          string   `json:"itemId"`
	FieldID         string   `json:"fieldId"`
	ItemName        string   `json:"itemName"`
	CredentialID    string   `json:"credentialId"`
	UserHandle      string   `json:"userHandle"`
	UserName        string   `json:"userName"`
	UserDisplayName string   `json:"userDisplayName"`
	Location        []string `json:"location"`
}

// PasskeyListResult lists the rpId's passkeys.
type PasskeyListResult struct {
	Status   string       `json:"status"`
	RPID     string       `json:"rpId,omitempty"`
	Passkeys []PasskeyRow `json:"passkeys"`
}

func (r PasskeyListRequest) parse() (rpID string, allow map[string]bool, prf *passkey.PRFRequest, err error) {
	allow = map[string]bool{}
	ids := r.Allow
	rpID = r.RPID
	if len(r.Options) > 0 {
		var opts string
		if json.Unmarshal(r.Options, &opts) != nil {
			return "", nil, nil, errBadRequest
		}
		gr, err := passkey.ParseRequestOptions([]byte(opts))
		if err != nil {
			return "", nil, nil, errBadRequest
		}
		if gr.RPID != "" {
			rpID = gr.RPID
		}
		for _, id := range gr.AllowCredentials {
			allow[passkey.EncodeID(id)] = true
		}
		return rpID, allow, gr.PRF, nil
	}
	for _, e := range ids {
		id, err := base64.RawURLEncoding.DecodeString(e)
		if err != nil || len(id) == 0 {
			return "", nil, nil, errBadRequest
		}
		allow[passkey.EncodeID(id)] = true
	}
	return rpID, allow, nil, nil
}

// PasskeyList returns the passkeys for the rpId, after the caller check.
func PasskeyList(s *store.Store, r PasskeyListRequest, env Env) (PasskeyListResult, error) {
	rpID, allow, _, err := r.parse()
	if err != nil {
		return PasskeyListResult{}, err
	}
	rp, status := rpFor(r.Caller, rpID, env)
	if status != "" {
		return PasskeyListResult{Status: status, Passkeys: []PasskeyRow{}}, nil
	}
	t, _, err := s.Tree()
	if err != nil {
		return PasskeyListResult{}, err
	}
	recs, location := t.AllItems()
	rows := []PasskeyRow{}
	for _, rec := range recs {
		for _, f := range rec.Item.Fields {
			p := f.Passkey
			if p == nil || p.RPID != rp || (len(allow) > 0 && !allow[p.CredentialID]) {
				continue
			}
			loc := location[rec.Meta.ID]
			if loc == nil {
				loc = []string{}
			}
			rows = append(rows, PasskeyRow{ItemID: rec.Meta.ID, FieldID: f.ID, ItemName: rec.Item.Name,
				CredentialID: p.CredentialID, UserHandle: p.UserHandle, UserName: p.UserName,
				UserDisplayName: p.UserDisplayName, Location: loc})
		}
	}
	return PasskeyListResult{Status: StatusOK, RPID: rp, Passkeys: rows}, nil
}

// PasskeyGetRequest signs in with one passkey.
type PasskeyGetRequest struct {
	PasskeyListRequest
	ItemID         string `json:"itemId"`
	FieldID        string `json:"fieldId"`
	ClientDataHash string `json:"clientDataHash"` // base64url SHA-256 from the browser or OS
	// Without Options, as in WebAuthn: {"eval":{"first","second"},"evalByCredential":{"<id>":{…}}},
	// base64url, not hashed.
	PRF json.RawMessage `json:"prf,omitempty"`
}

// PasskeyGetResult is the assertion. It has no key material of the passkey; PRF holds
// the keys the site asked for.
type PasskeyGetResult struct {
	Status            string `json:"status"`
	CredentialID      string `json:"credentialId,omitempty"`
	UserHandle        string `json:"userHandle,omitempty"`
	AuthenticatorData string `json:"authenticatorData,omitempty"`
	Signature         string `json:"signature,omitempty"`
	ResponseJSON      string `json:"responseJson,omitempty"` // Android AuthenticationResponseJSON
	// Missing if the site didn't ask, or if the passkey has no PRF secret.
	PRF *passkey.PRFResult `json:"prf,omitempty"`
}

// PasskeyGet checks the caller again, signs in the core and records "last used"
// on this device. Call only after user verification in the sheet.
func PasskeyGet(s *store.Store, r PasskeyGetRequest, env Env) (PasskeyGetResult, error) {
	rpID, allow, asked, err := r.parse()
	if err != nil {
		return PasskeyGetResult{}, err
	}
	if len(r.Options) == 0 {
		if asked, err = passkey.ParsePRF(r.PRF, false); err != nil {
			return PasskeyGetResult{}, errBadRequest
		}
	}
	cdh, err := base64.RawURLEncoding.DecodeString(r.ClientDataHash)
	if err != nil || len(cdh) != 32 {
		return PasskeyGetResult{}, errBadRequest
	}
	rp, status := rpFor(r.Caller, rpID, env)
	if status != "" {
		return PasskeyGetResult{Status: status}, nil
	}
	rec, err := s.Get(r.ItemID)
	if err != nil {
		return PasskeyGetResult{}, err
	}
	if rec.Kind != vault.RecordItem {
		return PasskeyGetResult{}, vault.ErrNotFound
	}
	var field *vault.Field
	for i := range rec.Item.Fields {
		if f := &rec.Item.Fields[i]; f.ID == r.FieldID && r.FieldID != "" && f.Passkey != nil {
			field = f
		}
	}
	if field == nil || field.Passkey.RPID != rp || (len(allow) > 0 && !allow[field.Passkey.CredentialID]) {
		return PasskeyGetResult{Status: StatusNoCredential}, nil
	}
	var authData, sig []byte
	if err := field.UsePasskeyKey(func(pkcs8 []byte) error {
		var err error
		authData, sig, err = passkey.Sign(pkcs8, rp, cdh)
		return err
	}); err != nil {
		return PasskeyGetResult{}, &vault.Error{Code: vault.CodeTampered, Msg: "This passkey can't be used"}
	}
	var prf *passkey.PRFResult
	if in := asked.For(field.Passkey.CredentialID); in != nil && field.Passkey.HasPRF {
		prf = &passkey.PRFResult{}
		if err := field.UsePRFSecret(func(secret []byte) error {
			var err error
			prf.Results, err = passkey.EvalPRF(secret, in)
			return err
		}); err != nil {
			return PasskeyGetResult{}, &vault.Error{Code: vault.CodeTampered, Msg: "This passkey can't be used"}
		}
	}
	credID, _ := base64.RawURLEncoding.DecodeString(field.Passkey.CredentialID)
	userHandle, _ := base64.RawURLEncoding.DecodeString(field.Passkey.UserHandle)
	resp, err := passkey.AssertionResponseJSON(credID, authData, sig, userHandle, prf)
	if err != nil {
		return PasskeyGetResult{}, err
	}
	if env.LastUsed != "" {
		_ = RecordLastUsed(env.LastUsed, r.ItemID, r.FieldID, env.Now) // device-only, best effort
	}
	return PasskeyGetResult{
		Status: StatusOK, CredentialID: field.Passkey.CredentialID, UserHandle: field.Passkey.UserHandle,
		AuthenticatorData: passkey.EncodeID(authData), Signature: passkey.EncodeID(sig),
		ResponseJSON: string(resp), PRF: prf,
	}, nil
}

// "Last used": a device-only file next to settings.json, never synced:
// {"format":1,"passkeys":{"<itemId>/<fieldId>":<unix ms>}}.

type lastUsedFile struct {
	Format   int              `json:"format"`
	Passkeys map[string]int64 `json:"passkeys"`
}

// RecordLastUsed writes the time for one passkey. A broken file is replaced.
func RecordLastUsed(path, itemID, fieldID string, now time.Time) error {
	f := lastUsedFile{Format: 1, Passkeys: map[string]int64{}}
	if b, err := readSmall(path, maxCacheBytes); err == nil {
		var old lastUsedFile
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&old) == nil && old.Format == 1 && old.Passkeys != nil && len(old.Passkeys) < 10000 {
			f = old
		}
	}
	if crypto.ValidateID(itemID) != nil || fieldID == "" || len(fieldID) > 64 {
		return errBadRequest
	}
	f.Passkeys[itemID+"/"+fieldID] = now.UnixMilli()
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}
