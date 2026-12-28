package importer

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func TestAndroidFacet(t *testing.T) {
	h512 := sha512.Sum512([]byte("cert"))
	h256 := sha256.Sum256([]byte("cert"))
	url512 := "android://" + base64.URLEncoding.EncodeToString(h512[:]) + "@com.example.mail/"
	std256 := "android://" + base64.RawStdEncoding.EncodeToString(h256[:]) + "@com.example.mail"

	a, ok := androidFacet(url512)
	if !ok || a.Package != "com.example.mail" || len(a.SHA512) != 1 || a.SHA512[0] != hex.EncodeToString(h512[:]) || len(a.SHA256) != 0 {
		t.Fatalf("sha512 %+v %v", a, ok)
	}
	a, ok = androidFacet(std256)
	if !ok || len(a.SHA256) != 1 || a.SHA256[0] != hex.EncodeToString(h256[:]) {
		t.Fatalf("sha256 %+v %v", a, ok)
	}
	for _, bad := range []string{
		"android://mockhash@com.example.mockapp/",                                          // wrong length
		"android://@com.example.mail/",                                                     // no hash
		"android://" + base64.URLEncoding.EncodeToString(h512[:]) + "@not a package/",      // bad package
		"android://" + base64.URLEncoding.EncodeToString(h512[:]) + "@nodots/",             // one label
		"https://" + base64.URLEncoding.EncodeToString(h512[:]) + "@com.example.mail/",     // other scheme
		"android://" + base64.URLEncoding.EncodeToString(h512[:]) + "!!@com.example.mail/", // not base64
	} {
		if _, ok := androidFacet(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A Google Password Manager app login becomes an Android app link; the item is named after
// the package when the row has no name.
func TestChromeImportAndroidAppLink(t *testing.T) {
	tv := newVault(t)
	h512 := sha512.Sum512([]byte("cert"))
	csv := "name,url,username,password,note\n" +
		",android://" + base64.URLEncoding.EncodeToString(h512[:]) + "@com.example.mail/,alice,Pw-1,\n"
	_, res := mustImport(t, tv.s, req(writeTemp(t, "g.csv", []byte(csv)), FormatChrome, ""))
	got := items(t, tv.s, res.FolderID)
	it := got["com.example.mail"]
	if it == nil {
		t.Fatalf("items %v", got)
	}
	var link *vault.Field
	for i := range it.Fields {
		if it.Fields[i].Kind == vault.FieldAndroidApp {
			link = &it.Fields[i]
		}
	}
	if link == nil || link.AndroidApp == nil || !link.IsReadOnly() || link.Label != "Android app" ||
		link.AndroidApp.SHA512[0] != hex.EncodeToString(h512[:]) {
		t.Fatalf("link %+v", link)
	}
}
