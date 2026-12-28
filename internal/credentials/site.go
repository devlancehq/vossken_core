// Package credentials is the credential provider's logic: which items match a
// website or Android app, which values fill, passkey create and sign-in, and the
// Digital Asset Links check.
//
// An item matches when one of its Website fields has the same registrable domain
// (eTLD+1, from the embedded Public Suffix List) as an https page. Never matched:
// http, IP addresses, localhost / .local, hosts without a registrable domain, and
// public suffixes. Hosts are compared in ASCII (punycode).
package credentials

import (
	"errors"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// ErrSiteRefused: this page or host is never offered logins.
var ErrSiteRefused = errors.New("credentials: site not allowed")

// Site is a host that passed the rules, with its registrable domain.
type Site struct {
	Host   string // ASCII, lower case, no trailing dot
	Domain string // registrable domain (eTLD+1) of Host
}

// hostProfile is the IDNA profile, so look-alike Unicode becomes a different
// xn-- label instead of matching.
var hostProfile = idna.New(
	idna.MapForLookup(),
	idna.BidiRule(),
	idna.VerifyDNSLength(true),
	idna.StrictDomainName(true),
	idna.Transitional(false),
)

// ASCIIHost lower-cases, drops one trailing dot and converts to punycode.
func ASCIIHost(host string) (string, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return "", ErrSiteRefused
	}
	a, err := hostProfile.ToASCII(host)
	if err != nil || a == "" {
		return "", ErrSiteRefused
	}
	return strings.ToLower(a), nil
}

// SiteOf applies the host rules to a bare host name.
func SiteOf(host string) (Site, error) {
	if strings.ContainsAny(host, "[]:%/\\@ ") || net.ParseIP(host) != nil {
		return Site{}, ErrSiteRefused // IP literals and anything that isn't a name
	}
	h, err := ASCIIHost(host)
	if err != nil {
		return Site{}, err
	}
	if net.ParseIP(h) != nil || !strings.Contains(h, ".") || allDigitsAndDots(h) {
		return Site{}, ErrSiteRefused
	}
	for _, local := range []string{"localhost", "local"} {
		if h == local || strings.HasSuffix(h, "."+local) {
			return Site{}, ErrSiteRefused
		}
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(h) // fails if h is itself a public suffix
	if err != nil || d == "" {
		return Site{}, ErrSiteRefused
	}
	return Site{Host: h, Domain: d}, nil
}

// allDigitsAndDots catches numeric forms net.ParseIP misses, such as "127.1".
func allDigitsAndDots(h string) bool {
	return strings.Trim(h, "0123456789.") == ""
}

// ParseWebOrigin parses the page origin ("https://host[:port]"). Only https; no
// user info, path, query or fragment.
func ParseWebOrigin(origin string) (Site, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Host == "" {
		return Site{}, ErrSiteRefused
	}
	return SiteOf(u.Hostname())
}

// SiteOfWebsite reads an item's Website value. No scheme means https; http still
// names the site (the page itself must be https). Other schemes never match.
func SiteOfWebsite(value string) (Site, bool) {
	v := strings.TrimSpace(value)
	if v == "" || len(v) > 2048 {
		return Site{}, false
	}
	if !strings.Contains(v, "://") {
		v = "https://" + v
	}
	u, err := url.Parse(v)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Site{}, false
	}
	s, err := SiteOf(u.Hostname())
	return s, err == nil
}

// RPIDAllowed: a WebAuthn rpId must be the caller's host or a parent of it, and
// not a public suffix.
func RPIDAllowed(rpID string, caller Site) error {
	rp, err := SiteOf(rpID)
	if err != nil {
		return err
	}
	if rp.Domain != caller.Domain || (caller.Host != rp.Host && !strings.HasSuffix(caller.Host, "."+rp.Host)) {
		return ErrSiteRefused
	}
	return nil
}

// PSLVersion names the embedded Public Suffix List version.
func PSLVersion() string { return publicsuffix.List.String() }
