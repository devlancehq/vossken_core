package credentials

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	certA = sha256.Sum256([]byte("cert A"))
	certB = sha256.Sum256([]byte("cert B"))
)

func colonHex(b [32]byte) string {
	h := strings.ToUpper(hex.EncodeToString(b[:]))
	parts := make([]string, 0, 32)
	for i := 0; i < 64; i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

func links(pkg string, cert [32]byte, relations ...string) string {
	return `[{"relation":["` + strings.Join(relations, `","`) + `"],"target":{"namespace":"android_app","package_name":"` +
		pkg + `","sha256_cert_fingerprints":["` + colonHex(cert) + `"]}}]`
}

func TestParseAssetLinks(t *testing.T) {
	apps, err := ParseAssetLinks([]byte(links("com.github.android", certA, RelationLoginCreds, "delegate_permission/common.handle_all_urls")))
	if err != nil || len(apps) != 1 || !Allows(apps, "com.github.android", [][]byte{certA[:]}) {
		t.Fatalf("%+v %v", apps, err)
	}
	if Allows(apps, "com.github.android", [][]byte{certB[:]}) || Allows(apps, "com.evil", [][]byte{certA[:]}) {
		t.Fatal("wrong cert / package allowed")
	}
	// handle_all_urls alone is not enough.
	apps, _ = ParseAssetLinks([]byte(links("com.github.android", certA, "delegate_permission/common.handle_all_urls")))
	if Allows(apps, "com.github.android", [][]byte{certA[:]}) {
		t.Fatal("handle_all_urls accepted")
	}
	// web targets, include statements, malformed statements are skipped.
	mixed := `[{"relation":["` + RelationLoginCreds + `"],"target":{"namespace":"web","site":"https://x.com"}},
	{"include":"https://other.example/.well-known/assetlinks.json"},
	{"relation":"` + RelationLoginCreds + `","target":{"namespace":"android_app","package_name":"a.b","sha256_cert_fingerprints":["` + colonHex(certA) + `"]}},
	{"relation":["` + RelationLoginCreds + `"],"target":{"namespace":"android_app","package_name":"a.b","sha256_cert_fingerprints":["zz"]}}]`
	apps, err = ParseAssetLinks([]byte(mixed))
	if err != nil || len(apps) != 0 {
		t.Fatalf("mixed: %+v %v", apps, err)
	}
	for _, bad := range []string{``, `{}`, `null`, `"x"`, `[1]`, `[] []`, `[{"relation":[]}`} {
		if _, err := ParseAssetLinks([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzParseAssetLinks(f *testing.F) {
	f.Add([]byte(links("com.a.b", certA, RelationLoginCreds)))
	f.Add([]byte(`[{"include":"x"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		apps, err := ParseAssetLinks(b)
		if err != nil {
			return
		}
		for _, a := range apps {
			if !validPackage(a.Package) || len(a.SHA256) == 0 {
				t.Fatalf("bad app %+v", a)
			}
			for _, fp := range a.SHA256 {
				if raw, err := hex.DecodeString(fp); err != nil || len(raw) != 32 {
					t.Fatalf("bad fingerprint %q", fp)
				}
			}
		}
	})
}

type fakeFetch struct {
	calls int
	body  string
	err   error
}

func (f *fakeFetch) fetch(_ context.Context, host string) ([]byte, error) {
	f.calls++
	return []byte(f.body), f.err
}

func TestAssetLinksCheckAndCache(t *testing.T) {
	cache := filepath.Join(t.TempDir(), "assetlinks.json")
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ff := &fakeFetch{body: links("com.github.android", certA, RelationLoginCreds)}
	certs := [][]byte{certA[:]}

	if !AssetLinksCheck(context.Background(), cache, "github.com", "com.github.android", certs, now, ff.fetch) {
		t.Fatal("not verified")
	}
	if fi, err := os.Stat(cache); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cache file: %v %v", fi, err)
	}
	// Fresh positive entry: no second fetch; cached-only check agrees.
	if !AssetLinksCheck(context.Background(), cache, "github.com", "com.github.android", certs, now.Add(23*time.Hour), ff.fetch) || ff.calls != 1 {
		t.Fatalf("cache not used (calls %d)", ff.calls)
	}
	if !AssetLinksCached(cache, "github.com", "com.github.android", certs, now) {
		t.Fatal("cached check failed")
	}
	if AssetLinksCached(cache, "github.com", "com.github.android", certs, now.Add(25*time.Hour)) {
		t.Fatal("stale entry trusted")
	}
	if AssetLinksCached(cache, "github.com", "com.github.android", certs, now.Add(-2*time.Minute)) {
		t.Fatal("entry from the future trusted (clock went back)")
	}
	// Negative entry: offline → not verified, kept for 1 h.
	ff2 := &fakeFetch{err: errors.New("offline")}
	if AssetLinksCheck(context.Background(), cache, "example.com", "com.github.android", certs, now, ff2.fetch) {
		t.Fatal("offline verified")
	}
	AssetLinksCheck(context.Background(), cache, "example.com", "com.github.android", certs, now.Add(59*time.Minute), ff2.fetch)
	if ff2.calls != 1 {
		t.Fatal("negative entry not cached")
	}
	AssetLinksCheck(context.Background(), cache, "example.com", "com.github.android", certs, now.Add(61*time.Minute), ff2.fetch)
	if ff2.calls != 2 {
		t.Fatal("negative entry kept too long")
	}
	// Broken cache → ignored (fetch again), never trusted.
	if err := os.WriteFile(cache, []byte(`{"format":1,"hosts":{"github.com":{"at":0,"ok":true,"apps":[],"x":1}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if AssetLinksCached(cache, "github.com", "com.github.android", certs, now) {
		t.Fatal("broken cache trusted")
	}
	// Refused hosts never fetch.
	ff3 := &fakeFetch{body: links("com.github.android", certA, RelationLoginCreds)}
	for _, h := range []string{"127.0.0.1", "localhost", "co.uk", ""} {
		if AssetLinksCheck(context.Background(), cache, h, "com.github.android", certs, now, ff3.fetch) {
			t.Errorf("%q verified", h)
		}
	}
	if ff3.calls != 0 {
		t.Fatal("refused host fetched")
	}
}

func TestPublicAddr(t *testing.T) {
	for a, want := range map[string]bool{
		"140.82.112.3": true, "2606:4700::1111": true, "127.0.0.1": false, "10.1.2.3": false, "192.168.0.1": false,
		"172.16.5.4": false, "169.254.1.1": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fe80::1": false, "fc00::1": false, "224.0.0.1": false, "::ffff:127.0.0.1": false,
	} {
		if got := PublicAddr(netip.MustParseAddr(a)); got != want {
			t.Errorf("%s: %v", a, got)
		}
	}
}
