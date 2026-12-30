package credentials

import (
	"github.com/devlancehq/vossken_core/internal/vault"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

// LoginIdentity names one login on one website, without its password or 2FA code.
type LoginIdentity struct {
	ItemID      string `json:"itemId"`
	Website     string `json:"website"`  // registrable domain
	Username    string `json:"username"` // "" if missing or hidden
	HasPassword bool   `json:"hasPassword"`
	HasTOTP     bool   `json:"hasTotp"`
}

// PasskeyIdentity names one passkey, without its key material.
type PasskeyIdentity struct {
	ItemID       string `json:"itemId"`
	FieldID      string `json:"fieldId"`
	RPID         string `json:"rpId"`
	CredentialID string `json:"credentialId"` // base64url
	UserHandle   string `json:"userHandle"`   // base64url
	UserName     string `json:"userName"`
}

// IdentitiesResult is what an OS may know about the vault to suggest accounts.
type IdentitiesResult struct {
	Logins   []LoginIdentity   `json:"logins"`
	Passkeys []PasskeyIdentity `json:"passkeys"`
}

// Identities lists every login and passkey for the OS's own list of accounts, which
// the OS can read while the vault is locked. So it has no hidden values: hidden
// websites are left out and hidden usernames are empty. Call it only if the user
// turned this on.
func Identities(s *store.Store) (IdentitiesResult, error) {
	t, _, err := s.Tree()
	if err != nil {
		return IdentitiesResult{}, err
	}
	out := IdentitiesResult{Logins: []LoginIdentity{}, Passkeys: []PasskeyIdentity{}}
	recs, _ := t.AllItems()
	for _, r := range recs {
		_, password, totp := FillFields(r.Item)
		hasPassword := password != nil && password.Value != ""
		if hasPassword || totp != nil {
			username := visibleUsername(r.Item)
			for _, domain := range visibleDomains(r.Item) {
				out.Logins = append(out.Logins, LoginIdentity{ItemID: r.Meta.ID, Website: domain,
					Username: username, HasPassword: hasPassword, HasTOTP: totp != nil})
			}
		}
		for _, f := range r.Item.Fields {
			if p := f.Passkey; p != nil {
				out.Passkeys = append(out.Passkeys, PasskeyIdentity{ItemID: r.Meta.ID, FieldID: f.ID, RPID: p.RPID,
					CredentialID: p.CredentialID, UserHandle: p.UserHandle, UserName: p.UserName})
			}
		}
	}
	return out, nil
}

// visibleDomains returns the domains of the Website fields that aren't hidden, in
// order and each only once.
func visibleDomains(it *vault.Item) []string {
	var out []string
	seen := map[string]bool{}
	for i := range it.Fields {
		f := &it.Fields[i]
		if f.Kind != vault.FieldURL || f.IsReadOnly() || f.IsHidden() {
			continue
		}
		if s, ok := SiteOfWebsite(f.Value); ok && !seen[s.Domain] {
			seen[s.Domain] = true
			out = append(out, s.Domain)
		}
	}
	return out
}
