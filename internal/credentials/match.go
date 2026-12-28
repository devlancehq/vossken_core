package credentials

import (
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Candidate is one row of the provider's list. It has no hidden values;
// Username is shown only if that field is visible.
type Candidate struct {
	ItemID   string   `json:"itemId"`
	Rev      string   `json:"rev"`
	Name     string   `json:"name"`
	Subtitle string   `json:"subtitle"`
	Username string   `json:"username"`
	Icon     string   `json:"icon"`
	Location []string `json:"location"` // folder names from the top level; [] = top level
	Matches  bool     `json:"matches"`  // web / os: a Website field has the page's domain; app: linked or verified
	Website  string   `json:"website"`  // domain of the first visible Website field, or ""
	HasTOTP  bool     `json:"hasTotp"`  // a 2FA code can be filled
	// Why a hand-picked item can't be used here ("" = usable): "noWebsite" or "otherSite".
	Reason string `json:"reason,omitempty"`
}

// WebsiteSites returns the sites in the item's editable Website fields, in order,
// one per domain. Hidden fields count too.
func WebsiteSites(it *vault.Item) []Site {
	var out []Site
	seen := map[string]bool{}
	for _, f := range it.Fields {
		if f.Kind != vault.FieldURL || f.IsReadOnly() {
			continue
		}
		if s, ok := SiteOfWebsite(f.Value); ok && !seen[s.Domain] {
			seen[s.Domain] = true
			out = append(out, s)
		}
	}
	return out
}

// MatchesDomain reports whether a Website field has this registrable domain.
func MatchesDomain(it *vault.Item, domain string) bool {
	for _, s := range WebsiteSites(it) {
		if s.Domain == domain {
			return true
		}
	}
	return false
}

// List builds the rows for every item, matching rows first. match decides
// matching; usable returns why an item can't be used ("" = usable).
func List(t *vault.Tree, match func(*vault.Item) bool, usable func(*vault.Item) string) []Candidate {
	recs, location := t.AllItems()
	var first, rest []Candidate
	for _, r := range recs {
		sum := vault.Summarize(r)
		c := Candidate{ItemID: r.Meta.ID, Rev: sum.Rev, Name: sum.Name, Subtitle: sum.Subtitle,
			Icon: sum.Icon, Location: location[r.Meta.ID], Username: visibleUsername(r.Item),
			Website: visibleDomain(r.Item), HasTOTP: fillField(r.Item, vault.FieldTOTP) != nil}
		if c.Location == nil {
			c.Location = []string{}
		}
		c.Matches = match(r.Item)
		c.Reason = usable(r.Item)
		if c.Matches {
			first = append(first, c)
		} else {
			rest = append(rest, c)
		}
	}
	return append(first, rest...)
}

func visibleUsername(it *vault.Item) string {
	f := fillField(it, vault.FieldUsername)
	if f == nil {
		f = fillField(it, vault.FieldEmail)
	}
	if f == nil || f.IsHidden() {
		return ""
	}
	return f.Value
}

// visibleDomain is the domain of the first Website field that isn't hidden.
func visibleDomain(it *vault.Item) string {
	for i := range it.Fields {
		f := &it.Fields[i]
		if f.Kind != vault.FieldURL || f.IsReadOnly() || f.IsHidden() {
			continue
		}
		if s, ok := SiteOfWebsite(f.Value); ok {
			return s.Domain
		}
	}
	return ""
}

// fillField returns the first editable field of a kind.
func fillField(it *vault.Item, kind string) *vault.Field {
	for i := range it.Fields {
		if f := &it.Fields[i]; f.Kind == kind && !f.IsReadOnly() {
			return f
		}
	}
	return nil
}

// FillFields picks the fields to fill: username (first Username field, else first
// Email field), password and 2FA code. Each is nil if missing.
func FillFields(it *vault.Item) (username, password, totp *vault.Field) {
	username = fillField(it, vault.FieldUsername)
	if username == nil {
		username = fillField(it, vault.FieldEmail)
	}
	return username, fillField(it, vault.FieldPassword), fillField(it, vault.FieldTOTP)
}
