package credentials

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Digital Asset Links: an Android app may use a site's logins and passkeys only
// if https://<host>/.well-known/assetlinks.json grants get_login_creds to the
// app's package and one of its signing-certificate fingerprints (from Android's
// caller info, never the app's own claim). Anything wrong means not verified.

// RelationLoginCreds is the only relation that counts (handle_all_urls is not enough).
const RelationLoginCreds = "delegate_permission/common.get_login_creds"

// Cache lifetimes and size limits.
const (
	positiveTTL     = 24 * time.Hour
	negativeTTL     = time.Hour
	maxCacheHosts   = 500
	maxCacheBytes   = 1 << 20
	maxStatements   = 1000
	maxFingerprints = 64
)

// App is one android_app target allowed to use the site's logins.
type App struct {
	Package string   `json:"package"`
	SHA256  []string `json:"sha256"` // lowercase hex, 64 chars each
}

// ErrBadAssetLinks: the file isn't a valid statement list.
var ErrBadAssetLinks = errors.New("credentials: invalid assetlinks.json")

// ParseAssetLinks returns the android_app targets with RelationLoginCreds. The top
// level must be an array of objects. Malformed statements are skipped, and
// "include" statements are not followed.
func ParseAssetLinks(body []byte) ([]App, error) {
	var stmts []json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if dec.Decode(&stmts) != nil || dec.More() || stmts == nil || len(stmts) > maxStatements {
		return nil, ErrBadAssetLinks
	}
	apps := []App{}
	for _, raw := range stmts {
		var s struct {
			Relation []string `json:"relation"`
			Target   struct {
				Namespace    string   `json:"namespace"`
				PackageName  string   `json:"package_name"`
				Fingerprints []string `json:"sha256_cert_fingerprints"`
			} `json:"target"`
		}
		if len(raw) == 0 || raw[0] != '{' {
			return nil, ErrBadAssetLinks
		}
		if json.Unmarshal(raw, &s) != nil || !slices.Contains(s.Relation, RelationLoginCreds) ||
			s.Target.Namespace != "android_app" || !validPackage(s.Target.PackageName) ||
			len(s.Target.Fingerprints) > maxFingerprints {
			continue
		}
		app := App{Package: s.Target.PackageName, SHA256: []string{}}
		for _, fp := range s.Target.Fingerprints {
			if b, ok := parseFingerprint(fp); ok {
				app.SHA256 = append(app.SHA256, hex.EncodeToString(b))
			}
		}
		if len(app.SHA256) > 0 {
			apps = append(apps, app)
		}
	}
	return apps, nil
}

// parseFingerprint reads "AB:CD:…" (32 bytes, any case).
func parseFingerprint(s string) ([]byte, bool) {
	parts := strings.Split(s, ":")
	if len(parts) != 32 {
		return nil, false
	}
	b, err := hex.DecodeString(strings.Join(parts, ""))
	if err != nil || len(b) != 32 {
		return nil, false
	}
	return b, true
}

// validPackage checks the Java package-name shape (two or more segments).
func validPackage(p string) bool {
	if len(p) == 0 || len(p) > 255 {
		return false
	}
	segs := strings.Split(p, ".")
	if len(segs) < 2 {
		return false
	}
	for _, s := range segs {
		if s == "" {
			return false
		}
		for _, r := range s {
			if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	return true
}

// Allows reports whether apps contain pkg with one of certs (raw SHA-256).
func Allows(apps []App, pkg string, certs [][]byte) bool {
	ok := 0
	for _, a := range apps {
		if a.Package != pkg {
			continue
		}
		for _, fp := range a.SHA256 {
			want, err := hex.DecodeString(fp)
			if err != nil {
				continue
			}
			for _, c := range certs {
				ok |= subtle.ConstantTimeCompare(want, c)
			}
		}
	}
	return ok == 1
}

// Device-only cache next to settings.json; never in the vault, never synced.

type cacheEntry struct {
	At   int64 `json:"at"` // unix ms of the fetch
	OK   bool  `json:"ok"` // false = the fetch or parse failed
	Apps []App `json:"apps"`
}

type cacheFile struct {
	Format int                    `json:"format"`
	Hosts  map[string]*cacheEntry `json:"hosts"`
}

// readCache parses strictly; anything unreadable is treated as empty and fetched again.
func readCache(path string) *cacheFile {
	empty := &cacheFile{Format: 1, Hosts: map[string]*cacheEntry{}}
	b, err := readSmall(path, maxCacheBytes)
	if err != nil {
		return empty
	}
	var c cacheFile
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.More() || c.Format != 1 || c.Hosts == nil {
		return empty
	}
	for h, e := range c.Hosts {
		if e == nil || e.Apps == nil {
			return empty
		}
		if s, err := SiteOf(h); err != nil || s.Host != h {
			return empty
		}
	}
	return &c
}

func writeCache(path string, c *cacheFile) error {
	if len(c.Hosts) > maxCacheHosts { // drop the oldest
		hosts := make([]string, 0, len(c.Hosts))
		for h := range c.Hosts {
			hosts = append(hosts, h)
		}
		slices.SortFunc(hosts, func(a, b string) int { return int(c.Hosts[a].At - c.Hosts[b].At) })
		for _, h := range hosts[:len(hosts)-maxCacheHosts] {
			delete(c.Hosts, h)
		}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeAtomic(path, b)
}

func (e *cacheEntry) fresh(now time.Time) bool {
	age := now.Sub(time.UnixMilli(e.At))
	if age < -time.Minute { // the clock went back: don't trust the entry
		return false
	}
	if e.OK {
		return age < positiveTTL
	}
	return age < negativeTTL
}

// Fetcher gets assetlinks.json for host; tests replace it.
type Fetcher func(ctx context.Context, host string) ([]byte, error)

// AssetLinksCheck reports whether the app may use host's logins. It uses a fresh
// cache entry, or fetches once and caches the result (a failure for 1 h). Any
// error means false.
func AssetLinksCheck(ctx context.Context, cachePath, host, pkg string, certs [][]byte, now time.Time, fetch Fetcher) bool {
	site, err := SiteOf(host)
	if err != nil || !validPackage(pkg) || len(certs) == 0 {
		return false
	}
	c := readCache(cachePath)
	if e := c.Hosts[site.Host]; e != nil && e.fresh(now) {
		return e.OK && Allows(e.Apps, pkg, certs)
	}
	e := &cacheEntry{At: now.UnixMilli(), Apps: []App{}}
	if body, err := fetch(ctx, site.Host); err == nil {
		if apps, err := ParseAssetLinks(body); err == nil {
			e.OK, e.Apps = true, apps
		}
	}
	c.Hosts[site.Host] = e
	_ = writeCache(cachePath, c) // a failed write only means we fetch again next time
	return e.OK && Allows(e.Apps, pkg, certs)
}

// AssetLinksCached is AssetLinksCheck without network: only a fresh positive
// cache entry counts. Used for list rows and to re-check before filling or signing.
func AssetLinksCached(cachePath, host, pkg string, certs [][]byte, now time.Time) bool {
	site, err := SiteOf(host)
	if err != nil || !validPackage(pkg) || len(certs) == 0 {
		return false
	}
	e := readCache(cachePath).Hosts[site.Host]
	return e != nil && e.OK && e.fresh(now) && Allows(e.Apps, pkg, certs)
}
