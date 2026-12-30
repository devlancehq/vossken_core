package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/credentials"
	"github.com/devlancehq/vossken_core/internal/vault/store"
)

func credReq(t *testing.T, req any, files map[string]string) []byte {
	t.Helper()
	m := map[string]any{"request": req}
	for k, v := range files {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The credential calls through the API, and: no output of any API call contains the
// passkey's private key or PRF secret.
func TestCredentialAPIKeyNeverInOutput(t *testing.T) {
	h, _, _ := createVault(t)
	id := addItem(t, h, `{"name":"GitHub","folderId":null,"fields":[{"kind":"url","label":"Website","value":"github.com"},`+
		`{"kind":"username","label":"Username","value":"alice"},{"kind":"password","label":"Password","value":"pw-123"}]}`)
	web := map[string]any{"kind": "web", "origin": "https://github.com"}
	var outs [][]byte
	run := func(f func() (any, error)) json.RawMessage {
		t.Helper()
		b := call(f)
		outs = append(outs, b)
		e := decodeEnv(t, b)
		if !e.OK {
			t.Fatalf("%s", b)
		}
		return e.Data
	}

	opts, _ := json.Marshal(`{"rp":{"id":"github.com"},"user":{"id":"dXNlcg","name":"alice"},"challenge":"YQ",` +
		`"extensions":{"prf":{"eval":{"first":"b25l"}}}}`)
	var created credentials.PasskeyCreateResult
	json.Unmarshal(run(func() (any, error) {
		return apiPasskeyCreate(h, credReq(t, map[string]any{"caller": web, "options": json.RawMessage(opts), "newItemName": "github.com"}, nil))
	}), &created)
	if created.Status != "ok" || created.ResponseJSON == "" || created.PRF == nil || created.PRF.Results == nil {
		t.Fatalf("%+v", created)
	}
	var list credentials.PasskeyListResult
	json.Unmarshal(run(func() (any, error) {
		return apiPasskeyList(h, credReq(t, map[string]any{"caller": web, "rpId": "github.com"}, nil))
	}), &list)
	if len(list.Passkeys) != 1 {
		t.Fatalf("%+v", list)
	}
	p := list.Passkeys[0]
	cdh := sha256.Sum256([]byte("cd"))
	used := filepath.Join(t.TempDir(), "passkeys-used.json")
	var got credentials.PasskeyGetResult
	json.Unmarshal(run(func() (any, error) {
		return apiPasskeyGet(h, credReq(t, map[string]any{"caller": web, "rpId": "github.com", "itemId": p.ItemID,
			"fieldId": p.FieldID, "clientDataHash": base64.RawURLEncoding.EncodeToString(cdh[:]),
			"prf": json.RawMessage(`{"eval":{"first":"b25l"}}`)}, map[string]string{"lastUsed": used}))
	}), &got)
	if got.Status != "ok" || got.Signature == "" || got.PRF == nil || *got.PRF.Results != *created.PRF.Results {
		t.Fatalf("%+v", got)
	}
	var fill credentials.FillResult
	json.Unmarshal(run(func() (any, error) {
		return apiCredFill(h, credReq(t, map[string]any{"caller": web, "itemId": id}, nil))
	}), &fill)
	if fill.Password != "pw-123" || fill.Username != "alice" {
		t.Fatalf("%+v", fill)
	}
	var matches credentials.SaveMatchesResult
	login := map[string]any{"caller": web, "username": "alice", "password": "pw-456"}
	json.Unmarshal(run(func() (any, error) { return apiCredSaveMatches(h, credReq(t, login, nil)) }), &matches)
	if matches.Status != "update" || len(matches.Items) != 1 {
		t.Fatalf("%+v", matches)
	}
	login["itemId"], login["rev"] = matches.Items[0].ItemID, matches.Items[0].Rev
	var saved credentials.SaveResult
	json.Unmarshal(run(func() (any, error) { return apiCredSave(h, credReq(t, login, nil)) }), &saved)
	if saved.Status != "ok" || saved.ItemID != id {
		t.Fatalf("%+v", saved)
	}
	run(func() (any, error) { return apiCredCandidates(h, credReq(t, map[string]any{"caller": web}, nil)) })
	var names credentials.IdentitiesResult
	json.Unmarshal(run(func() (any, error) { return apiCredIdentities(h) }), &names)
	if len(names.Logins) != 1 || names.Logins[0].ItemID != id || len(names.Passkeys) != 1 ||
		names.Passkeys[0].CredentialID != p.CredentialID {
		t.Fatalf("%+v", names)
	}
	var item itemView
	json.Unmarshal(run(func() (any, error) { return apiGetItem(h, p.ItemID) }), &item)
	for _, f := range item.Fields {
		if f.ID != p.FieldID {
			continue
		}
		at, _ := f.Info["createdAt"].(string)
		if _, err := time.Parse(time.RFC3339, at); err != nil || f.Info["hasPrf"] != true || len(f.Info) != 2 {
			t.Fatalf("passkey info %v", f.Info)
		}
	}
	run(func() (any, error) { return apiListItems(h, nil) })
	run(func() (any, error) { return apiSearch(h, []byte("github")) })
	run(func() (any, error) { return apiListTree(h) })
	for _, part := range []string{"", "value", "privateKey", "key", "prfSecret", "ext"} {
		for _, copy := range []bool{false, true} {
			b := call(func() (any, error) { return apiPart(h, p.ItemID, p.FieldID, part, copy) })
			outs = append(outs, b)
			if decodeEnv(t, b).OK {
				t.Fatalf("passkey part %q revealed: %s", part, b)
			}
		}
	}
	// Duplicate never copies passkeys.
	run(func() (any, error) { return apiDuplicateItem(h, p.ItemID, "copy") })

	var secrets [][]byte
	with(h, func(s *store.Store) (any, error) {
		rec, err := s.Get(p.ItemID)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range rec.Item.Fields {
			if f.Passkey != nil {
				collect := func(k []byte) error {
					secrets = append(secrets, bytes.Clone(k), []byte(base64.StdEncoding.EncodeToString(k)),
						[]byte(base64.RawURLEncoding.EncodeToString(k)), []byte(hex.EncodeToString(k)))
					return nil
				}
				f.UsePasskeyKey(collect)
				f.UsePRFSecret(collect)
			}
		}
		return nil, nil
	})
	if len(secrets) != 8 {
		t.Fatal("no stored key found")
	}
	for _, o := range outs {
		for _, s := range secrets {
			if bytes.Contains(o, s) {
				t.Fatalf("private key in an API output: %s", o)
			}
		}
		for _, name := range []string{"privateKey", "prfSecret"} {
			if bytes.Contains(o, []byte(name)) {
				t.Fatalf("%s key name in an output: %s", name, o)
			}
		}
	}
}

func TestCredentialAPIRefusesBadInput(t *testing.T) {
	h, _, _ := createVault(t)
	for name, raw := range map[string]string{
		"unknown key":   `{"request":{"caller":{"kind":"web","origin":"https://a.com"}},"x":1}`,
		"relative path": `{"request":{"caller":{"kind":"web","origin":"https://a.com"}},"assetLinksCache":"rel/x.json"}`,
		"bad caller":    `{"request":{"caller":{"kind":"nope"}}}`,
		"not json":      `{`,
	} {
		if e := decodeEnv(t, call(func() (any, error) { return apiCredCandidates(h, []byte(raw)) })); e.OK {
			t.Errorf("%s accepted", name)
		}
	}
	mustOK(t, func() (any, error) { return apiLock(h) })
	if e := decodeEnv(t, call(func() (any, error) {
		return apiCredCandidates(h, []byte(`{"request":{"caller":{"kind":"web","origin":"https://a.com"}}}`))
	})); e.OK || e.Error.Code != "LOCKED" {
		t.Fatalf("locked: %+v", e)
	}
}

func TestAssetLinksCheckAPI(t *testing.T) {
	cert := sha256.Sum256([]byte("c"))
	fp := strings.ToUpper(hex.EncodeToString(cert[:]))
	colon := make([]string, 0, 32)
	for i := 0; i < 64; i += 2 {
		colon = append(colon, fp[i:i+2])
	}
	body := `[{"relation":["delegate_permission/common.get_login_creds"],"target":{"namespace":"android_app",` +
		`"package_name":"com.a.b","sha256_cert_fingerprints":["` + strings.Join(colon, ":") + `"]}}]`
	var gotUA string
	assetLinksFetcher = func(ua string) credentials.Fetcher {
		gotUA = ua
		return func(context.Context, string) ([]byte, error) { return []byte(body), nil }
	}
	t.Cleanup(func() { assetLinksFetcher = credentials.NewFetcher })
	cache := filepath.Join(t.TempDir(), "al.json")
	req := func(host, ua string) []byte {
		b, _ := json.Marshal(map[string]any{"cachePath": cache, "host": host, "package": "com.a.b",
			"certs": []string{hex.EncodeToString(cert[:])}, "userAgent": ua})
		return b
	}
	var d struct{ Verified bool }
	json.Unmarshal(mustOK(t, func() (any, error) { return apiAssetLinksCheck(req("example.com", "Vossken/1.0.0")) }), &d)
	if !d.Verified || gotUA != "Vossken/1.0.0" {
		t.Fatalf("verified %v ua %q", d.Verified, gotUA)
	}
	json.Unmarshal(mustOK(t, func() (any, error) { return apiAssetLinksCheck(req("127.0.0.1", "Vossken/1.0.0")) }), &d)
	if d.Verified {
		t.Fatal("IP verified")
	}
	for _, ua := range []string{"", "Mozilla/5.0", "Vossken/1.0 (user@example.com)", "Vossken/"} {
		if e := decodeEnv(t, call(func() (any, error) { return apiAssetLinksCheck(req("example.com", ua)) })); e.OK {
			t.Errorf("user agent %q accepted", ua)
		}
	}
}
