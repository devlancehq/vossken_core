package credentials

import (
	"strings"
	"testing"
)

func TestParseWebOrigin(t *testing.T) {
	ok := map[string][2]string{ // origin → host, domain
		"https://github.com":              {"github.com", "github.com"},
		"https://login.github.com":        {"login.github.com", "github.com"},
		"https://www.passkeys.io/":        {"www.passkeys.io", "passkeys.io"},
		"https://GitHub.COM.":             {"github.com", "github.com"},
		"https://shop.example.co.uk":      {"shop.example.co.uk", "example.co.uk"},
		"https://alice.github.io":         {"alice.github.io", "alice.github.io"}, // PSL private section
		"https://bücher.de":               {"xn--bcher-kva.de", "xn--bcher-kva.de"},
		"https://xn--bcher-kva.de":        {"xn--bcher-kva.de", "xn--bcher-kva.de"},
		"https://example.com:8443":        {"example.com", "example.com"},
		"https://a.b.c.example.com.au":    {"a.b.c.example.com.au", "example.com.au"},
		"https://foo.unknowntld":          {"foo.unknowntld", "foo.unknowntld"}, // "*" default rule
		"https://sub.blogspot.com":        {"sub.blogspot.com", "sub.blogspot.com"},
		"https://123.example.com":         {"123.example.com", "example.com"},
		"https://dashed-name.example.org": {"dashed-name.example.org", "example.org"},
	}
	for o, want := range ok {
		s, err := ParseWebOrigin(o)
		if err != nil || s.Host != want[0] || s.Domain != want[1] {
			t.Errorf("%s: got %+v %v, want %v", o, s, err, want)
		}
	}
	refused := []string{
		"http://github.com", "https://127.0.0.1", "https://[::1]", "https://10.0.0.1:443", "https://127.1",
		"https://localhost", "https://app.localhost", "https://printer.local", "https://co.uk", "https://github.io",
		"https://com", "file:///etc/passwd", "data:text/html,x", "about:blank", "https://", "https://user:pw@github.com",
		"https://github.com/login", "https://github.com?x=1", "https://github.com#x", "ftp://github.com",
		"https://" + strings.Repeat("a", 64) + ".com", "https://exa mple.com", "javascript:alert(1)",
		"https://github.com%2Eevil.com", "https://ⅼocalhost",
	}
	for _, o := range refused {
		if s, err := ParseWebOrigin(o); err == nil {
			t.Errorf("%s: accepted as %+v", o, s)
		}
	}
}

func TestLookAlikesDontMatch(t *testing.T) {
	real, _ := SiteOfWebsite("github.com")
	for _, fake := range []string{
		"https://gіthub.com",  // Cyrillic і
		"https://github.corn", // rn
		"https://githuƀ.com",
		"https://github.com.evil.com",
		"https://evilgithub.com",
		"https://github.co",
	} {
		s, err := ParseWebOrigin(fake)
		if err == nil && s.Domain == real.Domain {
			t.Errorf("%s matched github.com", fake)
		}
	}
	// Full-width letters map to ASCII under UTS 46 (same name, not a look-alike).
	s, err := ParseWebOrigin("https://ｇｉｔｈｕｂ.com")
	if err != nil || s.Domain != "github.com" {
		t.Errorf("full-width: %+v %v", s, err)
	}
}

func TestSiteOfWebsite(t *testing.T) {
	for v, domain := range map[string]string{
		"github.com": "github.com", " https://github.com/login?next=/ ": "github.com",
		"http://example.com": "example.com", "login.example.co.uk/path": "example.co.uk",
	} {
		s, ok := SiteOfWebsite(v)
		if !ok || s.Domain != domain {
			t.Errorf("%q: %+v %v", v, s, ok)
		}
	}
	for _, v := range []string{"", "ftp://github.com", "javascript:alert(1)", "192.168.1.1", "localhost:8080", "co.uk", "not a url"} {
		if s, ok := SiteOfWebsite(v); ok {
			t.Errorf("%q accepted: %+v", v, s)
		}
	}
}

func TestRPIDAllowed(t *testing.T) {
	caller, _ := ParseWebOrigin("https://login.www.example.co.uk")
	for _, rp := range []string{"login.www.example.co.uk", "www.example.co.uk", "example.co.uk", "EXAMPLE.co.uk"} {
		if err := RPIDAllowed(rp, caller); err != nil {
			t.Errorf("%s refused", rp)
		}
	}
	for _, rp := range []string{"co.uk", "uk", "other.co.uk", "evil.example.co.uk", "example.com", "", "xample.co.uk"} {
		if RPIDAllowed(rp, caller) == nil {
			t.Errorf("%s allowed", rp)
		}
	}
	gh, _ := ParseWebOrigin("https://alice.github.io")
	if RPIDAllowed("github.io", gh) == nil {
		t.Error("public suffix github.io allowed as rpId")
	}
}

// Pins a few answers of the embedded list, so an x/net update can't change matching
// unnoticed (update the table on purpose when the list changes).
func TestPSLPinned(t *testing.T) {
	if !strings.Contains(PSLVersion(), "public_suffix_list.dat") {
		t.Fatalf("version %q", PSLVersion())
	}
	for host, domain := range map[string]string{
		"a.b.example.com": "example.com", "x.example.co.jp": "example.co.jp", "x.y.appspot.com": "y.appspot.com",
		"x.s3.amazonaws.com": "x.s3.amazonaws.com", "www.gov.uk": "www.gov.uk",
	} {
		s, err := SiteOf(host)
		if err != nil || s.Domain != domain {
			t.Errorf("%s: %+v %v (want %s)", host, s, err, domain)
		}
	}
}

func FuzzParseWebOrigin(f *testing.F) {
	for _, s := range []string{"https://github.com", "https://bücher.de", "https://127.0.0.1", "https://co.uk"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, origin string) {
		s, err := ParseWebOrigin(origin)
		if err != nil {
			return
		}
		if s.Host == "" || s.Domain == "" || !strings.HasSuffix(s.Host, s.Domain) || s.Host != strings.ToLower(s.Host) {
			t.Fatalf("bad site %+v from %q", s, origin)
		}
		for _, r := range s.Host {
			if r > 127 {
				t.Fatalf("non-ASCII host %q", s.Host)
			}
		}
	})
}
