package importer

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/passkey"
	"github.com/devlancehq/vossken_core/internal/vault"
)

func p256Key(t testing.TB) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func receivedJSON(items, collections string) string {
	return `{"version":{"major":1,"minor":0},"exporterRpId":"mock.example","exporterDisplayName":"Mock App",` +
		`"timestamp":1798414660.127387,"accounts":[{"id":"QQ","username":"","email":"","collections":[` +
		collections + `],"items":[` + items + `]}]}`
}

func receivedReq(data string) Request {
	return Request{Source: DataSource([]byte(data)), Format: FormatReceived, Options: Options{Date: testDate}}
}

func TestReceivedLogin(t *testing.T) {
	tv := newVault(t)
	pv, res := mustImport(t, tv.s, receivedReq(receivedJSON(`{"id":"a","title":"Mock Shop",
		"creationAt":1700000000.977364,"modifiedAt":null,
		"scope":{"urls":["https:\/\/shop.example.com"],"androidApps":[
			{"bundleId":"com.example.shop","certificate":{"fingerprint":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`","hashAlg":"sha256"}},
			{"bundleId":"com.example.other"}]},
		"credentials":[
			{"type":"basic-auth","username":{"id":"x","fieldType":"string","value":"mock-user"},"password":{"fieldType":"concealed-string","value":"Mock-Pass-R-1"}},
			{"type":"totp","secret":"JBSWY3DPEHPK3PXP","period":60,"digits":8,"algorithm":"sha256","username":"mock-user","issuer":"Shop"},
			{"type":"note","content":{"fieldType":"string","value":"mock note text"}},
			{"type":"custom-fields","fields":[{"fieldType":"concealed-string","label":"Answer","value":"mock answer"},{"fieldType":"string","value":"mock plain"}]},
			{"type":"item-reference","reference":{"item":"b"}}]}`, "")))
	if pv.App != "Mock App" || res.FolderName != "Imported from Mock App · "+testDate {
		t.Fatalf("app %q, folder %q", pv.App, res.FolderName)
	}
	if want := (Counts{Items: 1, Logins: 1}); pv.Counts != want || res.Counts != want {
		t.Fatalf("counts %+v / %+v", pv.Counts, res.Counts)
	}
	if pv.NotImported != (NotImported{}) || pv.SkippedCount != 0 || pv.WarningCount != 0 {
		t.Fatalf("%+v", pv)
	}
	it := items(t, tv.s, res.FolderID)["Mock Shop"]
	if it == nil || it.CreatedAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("item %+v", it)
	}
	var kinds []string
	for _, f := range it.Fields {
		kinds = append(kinds, f.Kind)
		if f.TOTP != nil && (f.TOTP.Digits != 8 || f.TOTP.Period != 60 || f.TOTP.Algorithm != "SHA256" || f.TOTP.Issuer != "Shop") {
			t.Errorf("totp %d %d %s", f.TOTP.Digits, f.TOTP.Period, f.TOTP.Algorithm)
		}
		if f.Label == "Answer" && !f.Hidden {
			t.Error("a concealed field is visible")
		}
	}
	if got, want := strings.Join(kinds, " "), "username url androidApp password totp text text text note"; !strings.EqualFold(got, want) {
		t.Errorf("fields %q, want %q", got, want)
	}
}

func passkeyJSON(id, handle, key string) string {
	return `{"type":"passkey","credentialId":"` + id + `","rpId":"shop.example.com","username":"mock-user",` +
		`"userDisplayName":"Mock User","userHandle":"` + handle + `","key":"` + key + `"}`
}

func TestReceivedPasskeySigns(t *testing.T) {
	key := p256Key(t)
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 20))
	for name, enc := range map[string]string{
		"base64url":       base64.RawURLEncoding.EncodeToString(key),
		"base64":          base64.StdEncoding.EncodeToString(key),
		"escaped slashes": strings.ReplaceAll(base64.StdEncoding.EncodeToString(key), "/", `\/`),
	} {
		t.Run(name, func(t *testing.T) {
			tv := newVault(t)
			pv, res := mustImport(t, tv.s, receivedReq(receivedJSON(
				`{"id":"a","title":"Mock Shop","credentials":[`+passkeyJSON(id, "dXNlcg", enc)+`]}`, "")))
			if want := (Counts{Items: 1, Logins: 1, Passkeys: 1}); pv.Counts != want {
				t.Fatalf("counts %+v", pv.Counts)
			}
			it := items(t, tv.s, res.FolderID)["Mock Shop"]
			var pk *vault.Field
			got := map[string]string{}
			for i, f := range it.Fields {
				got[f.Kind] = f.Value
				if f.Passkey != nil {
					pk = &it.Fields[i]
				}
			}
			if pk == nil || pk.Passkey.CredentialID != id || pk.Passkey.RPID != "shop.example.com" || pk.Passkey.UserHandle != "dXNlcg" {
				t.Fatalf("passkey %+v", pk)
			}
			if got[vault.FieldURL] != "https://shop.example.com" || got[vault.FieldUsername] != "mock-user" {
				t.Errorf("site and user name missing: %v", got)
			}
			hash := sha256.Sum256([]byte("client data"))
			err := pk.UsePasskeyKey(func(pkcs8 []byte) error {
				auth, sig, err := passkey.Sign(pkcs8, "shop.example.com", hash[:])
				if err != nil {
					return err
				}
				k, _ := x509.ParsePKCS8PrivateKey(key)
				digest := sha256.Sum256(append(auth, hash[:]...))
				if !ecdsa.VerifyASN1(&k.(*ecdsa.PrivateKey).PublicKey, digest[:], sig) {
					t.Error("the signature doesn't verify with the original key")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestReceivedUnusablePasskeys(t *testing.T) {
	tv := newVault(t)
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 20))
	good := base64.RawURLEncoding.EncodeToString(p256Key(t))
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	edDER, _ := x509.MarshalPKCS8PrivateKey(ed)
	bad := []string{
		passkeyJSON(id, "dXNlcg", base64.RawURLEncoding.EncodeToString(edDER)),
		passkeyJSON(id, "dXNlcg", ""),
		passkeyJSON("QQ", "dXNlcg", good), // credential ID too short
		passkeyJSON(id, "", good),
		passkeyJSON("!!", "dXNlcg", good),
	}
	var list []string
	for _, b := range bad {
		list = append(list, `{"id":"a","title":"Mock","credentials":[`+b+`]}`)
	}
	// The password next to an unusable passkey still comes in.
	list = append(list, `{"id":"b","title":"Both","credentials":[`+bad[0]+`,{"type":"basic-auth","password":{"value":"Mock-Pass-R-2"}}]}`)
	pv := mustPreview(t, tv.s, receivedReq(receivedJSON(strings.Join(list, ","), "")))
	if pv.Counts != (Counts{Items: 1, Logins: 1}) || pv.NotImported.Passkeys != 6 || pv.SkippedCount != 5 {
		t.Fatalf("%+v", pv)
	}
	if pv.Skipped[0] != (RowReason{Row: 1, Reason: skipPasskey}) {
		t.Errorf("skipped %+v", pv.Skipped[0])
	}
}

func TestReceivedOtherTypes(t *testing.T) {
	tv := newVault(t)
	ssh := base64.StdEncoding.EncodeToString(p256Key(t))
	pv, res := mustImport(t, tv.s, receivedReq(receivedJSON(`
		{"id":"1","title":"Card","credentials":[{"type":"credit-card","number":{"value":"4111111111111111"},"fullName":{"value":"Mock Name"},"verificationNumber":{"value":"123"},"pin":{"value":"9876"},"expiryDate":{"fieldType":"year-month","value":"2028-04"}}]},
		{"id":"2","title":"Note","credentials":[{"type":"note","content":{"value":"mock note"}}]},
		{"id":"3","title":"Key","credentials":[{"type":"ssh-key","keyType":"ssh-ed25519","privateKey":"`+ssh+`"}]},
		{"id":"4","title":"API","credentials":[{"type":"api-key","key":{"value":"mock-api-key"},"url":{"value":"https://api.example.com"}}]},
		{"id":"5","title":"Home","credentials":[{"type":"wifi","ssid":{"value":"Mock Net"},"passphrase":{"value":"Mock-Pass-R-3"}}]},
		{"id":"6","title":"Me","credentials":[{"type":"address","city":{"value":"Mock City"}}]},
		{"id":"7","title":"New","credentials":[{"type":"from-the-future"}]},
		{"id":"8","title":"File","credentials":[{"type":"file","name":"mock.txt"}]},
		{"id":"9","title":"Broken","credentials":[{"type":"basic-auth","username":7}]},
		{"id":"10","title":"","credentials":[]}`, "")))
	if want := (Counts{Items: 5, Logins: 2, Cards: 1, Notes: 1, SSHKeys: 1}); pv.Counts != want {
		t.Errorf("counts %+v", pv.Counts)
	}
	if want := (NotImported{Attachments: 1, Identities: 1, Other: 2}); pv.NotImported != want {
		t.Errorf("not imported %+v", pv.NotImported)
	}
	if pv.SkippedCount != 5 {
		t.Errorf("skipped %+v", pv.Skipped)
	}
	got := items(t, tv.s, res.FolderID)
	for _, f := range got["Card"].Fields {
		if f.Label == labelCardExpiry && f.Value != "04/28" {
			t.Errorf("expiry %q", f.Value)
		}
	}
	if k := got["Key"].Fields[0].Key; k == nil || !strings.HasPrefix(k.Value, "-----BEGIN PRIVATE KEY-----") {
		t.Error("the private key isn't PEM")
	}
}

func TestReceivedCollections(t *testing.T) {
	tv := newVault(t)
	login := func(id string) string {
		return `{"id":"` + id + `","title":"Item ` + id + `","credentials":[{"type":"basic-auth","password":{"value":"Mock-Pass-R-4"}}]}`
	}
	_, res := mustImport(t, tv.s, receivedReq(receivedJSON(login("a")+","+login("b")+","+login("c"),
		`{"id":"w","title":"Work","items":[{"item":"a"}],"subCollections":[{"id":"s","title":"Servers","items":[{"item":"b"},{"item":"a"}]}]},{"id":"e","title":"Empty","items":[]}`)))
	subs := subFolders(t, tv.s, res.FolderID)
	if len(subs) != 2 || subs["Work"] == "" || subs["Work / Servers"] == "" {
		t.Fatalf("folders %v", subs)
	}
	if items(t, tv.s, subs["Work"])["Item a"] == nil || items(t, tv.s, subs["Work / Servers"])["Item b"] == nil ||
		items(t, tv.s, res.FolderID)["Item c"] == nil {
		t.Error("an item is in the wrong folder")
	}
}

func TestReceivedRefused(t *testing.T) {
	tv := newVault(t)
	for name, data := range map[string]string{
		"empty": "", "not JSON": "hello", "no accounts": `{"version":{"major":1}}`,
		"newer version": `{"version":{"major":2},"accounts":[]}`,
		"duplicate key": `{"accounts":[],"Accounts":[]}`,
	} {
		_, err := RunPreview(tv.s, receivedReq(data))
		if vault.CodeOf(err) != CodeFormat {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := RunPreview(tv.s, receivedReq(`{"accounts":`+strings.Repeat("[", 40)+strings.Repeat("]", 40)+`}`))
	wantErr(t, err, ErrJSONTooDeep)
	pv := mustPreview(t, tv.s, receivedReq(receivedJSON("", "")))
	if pv.Counts.Items != 0 {
		t.Error("items from nothing")
	}
	_, err = RunCommit(tv.s, receivedReq(receivedJSON("", " ")), pv.FileSHA256)
	wantErr(t, err, ErrChanged)
	if _, err := ParseFormat(string(FormatReceived)); err == nil {
		t.Error("received data must not be readable as a file")
	}
}

func TestReceivedAppName(t *testing.T) {
	for name, want := range map[string]string{
		`Mock\n  App`: "Mock App", "": "another app", strings.Repeat("a", 100): strings.Repeat("a", 64),
	} {
		p, err := parseReceived([]byte(`{"exporterDisplayName":"` + name + `","accounts":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := appName(p, FormatReceived, Options{}); got != want {
			t.Errorf("%q: %q", name, got)
		}
	}
}

func TestReceivedKeepsTheCallersData(t *testing.T) {
	data := []byte(receivedJSON("", ""))
	before := string(data)
	if _, _, err := load(Request{Source: DataSource(data), Format: FormatReceived}); err != nil || string(data) != before {
		t.Errorf("%v, changed %v", err, string(data) != before)
	}
}

// No value or key of the sent data appears in a preview or result.
func TestReceivedNoValues(t *testing.T) {
	tv := newVault(t)
	key := base64.RawURLEncoding.EncodeToString(p256Key(t))
	id := base64.RawURLEncoding.EncodeToString(make([]byte, 20))
	pv, res := mustImport(t, tv.s, receivedReq(receivedJSON(`{"id":"a","title":"Mock Title","credentials":[`+
		passkeyJSON(id, "dXNlcg", key)+`,{"type":"basic-auth","username":{"value":"mock-user"},"password":{"value":"Mock-Pass-R-5"}},
		{"type":"passkey","rpId":"bad.example"}]}`, "")))
	out := string(toJSON(t, pv)) + string(toJSON(t, res))
	for _, v := range []string{key, id, "Mock Title", "mock-user", "Mock-Pass-R-5", "shop.example.com", "bad.example"} {
		if strings.Contains(out, v) {
			t.Errorf("%q leaked", v)
		}
	}
	if !json.Valid([]byte(out[:strings.Index(out, "}{")+1])) {
		t.Error("result isn't JSON")
	}
}
