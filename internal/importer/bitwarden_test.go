package importer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// bwKDF are the KDF settings of a generated protected file.
type bwKDF struct{ typ, iter, mem, par int }

var (
	fastPBKDF2 = bwKDF{bwKDFPBKDF2, 1000, 0, 0}
	fastArgon2 = bwKDF{bwKDFArgon2id, 1, 16, 1}
)

// encrypt writes an EncString type 2 the way the format notes in
// bitwarden_crypto.go describe (test-only encryptor).
func encrypt(t *testing.T, encKey, macKey, pt []byte) string {
	t.Helper()
	iv := make([]byte, 16)
	_, _ = rand.Read(iv)
	n := aes.BlockSize - len(pt)%aes.BlockSize
	padded := append(bytes.Clone(pt), bytes.Repeat([]byte{byte(n)}, n)...)
	block, _ := aes.NewCipher(encKey)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)
	m := hmac.New(sha256.New, macKey)
	m.Write(iv)
	m.Write(ct)
	b := base64.StdEncoding.EncodeToString
	return "2." + b(iv) + "|" + b(ct) + "|" + b(m.Sum(nil))
}

// protect builds a password-protected export around plain.
func protect(t *testing.T, plain []byte, password string, k bwKDF) map[string]any {
	t.Helper()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	f := &bwFile{Salt: base64.StdEncoding.EncodeToString(salt), KDFType: &k.typ, KDFIterations: &k.iter}
	doc := map[string]any{"encrypted": true, "passwordProtected": true, "salt": f.Salt, "kdfType": k.typ,
		"kdfIterations": k.iter}
	if k.typ == bwKDFArgon2id {
		f.KDFMemory, f.KDFParallelism = &k.mem, &k.par
		doc["kdfMemory"], doc["kdfParallelism"] = k.mem, k.par
	}
	key, err := deriveFileKey(f, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	encKey, macKey, err := stretch(key)
	if err != nil {
		t.Fatal(err)
	}
	doc["encKeyValidation_DO_NOT_EDIT"] = encrypt(t, encKey, macKey, []byte("7f3c2a9e-1b4d-4c8e-9a6f-2d5e8b1c0a3f"))
	doc["data"] = encrypt(t, encKey, macKey, plain)
	return doc
}

func protectedFile(t *testing.T, doc map[string]any) string {
	t.Helper()
	return writeTemp(t, "bw.json", toJSON(t, doc))
}

func TestBitwardenPlain(t *testing.T) {
	tv := newVault(t)
	pv, res := mustImport(t, tv.s, req(fixturePath(t, "bitwarden.json"), FormatBitwarden, ""))
	checkBitwardenResult(t, tv, pv, res, false)
}

func checkBitwardenResult(t *testing.T, tv *testVault, pv Preview, res Result, protected bool) {
	t.Helper()
	if pv.PasswordProtected != protected || pv.NeedsPassword {
		t.Fatalf("protected %v needs %v", pv.PasswordProtected, pv.NeedsPassword)
	}
	wantCounts := Counts{Items: 5, Logins: 2, Cards: 1, Notes: 1, SSHKeys: 1, Folders: 3}
	if pv.Counts != wantCounts || res.Counts != wantCounts {
		t.Fatalf("counts %+v", pv.Counts)
	}
	if pv.NotImported != (NotImported{Passkeys: 1, Identities: 1, Other: 1}) {
		t.Fatalf("not imported %+v", pv.NotImported)
	}
	wantSkipped := []RowReason{{5, skipIdentity}, {6, skipOtherType}, {8, skipEmpty}}
	if !reflect.DeepEqual(pv.Skipped, wantSkipped) {
		t.Fatalf("skipped %+v", pv.Skipped)
	}
	if len(pv.Columns) != 0 {
		t.Fatal("JSON has no columns")
	}

	subs := subFolders(t, tv.s, res.FolderID)
	if len(subs) != 3 || subs["Mock Work"] == "" || subs["mock work (2)"] == "" || subs["Mock Empty"] == "" {
		t.Fatalf("sub-folders %v", subs)
	}
	git := items(t, tv.s, subs["Mock Work"])["Mock Git"]
	want := []fieldView{
		{vault.FieldUsername, "Username", "git-mock"},
		{vault.FieldURL, "Website", "https://git.example.com"},
		{vault.FieldURL, "Website", "https://git2.example.com/login"},
		{vault.FieldPassword, "Password", "Mock-Pass-Oscar-1212"},
		{vault.FieldTOTP, "2FA code", "2FA code"},
		{vault.FieldText, "Mock recovery", "mock-recovery-mike"},
		{vault.FieldText, "Mock plan", "mock-plan-november"},
		{vault.FieldText, "Mock flag", "true"},
		{vault.FieldNote, "Note", "mock git note"},
	}
	if !reflect.DeepEqual(fieldList(git), want) {
		t.Fatalf("git fields %+v", fieldList(git))
	}
	if !git.Fields[5].IsHidden() || git.Fields[6].IsHidden() {
		t.Fatal("custom field hidden flags not kept")
	}
	if git.CreatedAt != "2023-05-06T07:08:09Z" {
		t.Fatalf("createdAt %q", git.CreatedAt)
	}
	if items(t, tv.s, subs["mock work (2)"])["Mock Note"] == nil {
		t.Fatal("note not in its folder")
	}
	root := items(t, tv.s, res.FolderID)
	card := root["Mock Card"]
	if card == nil {
		t.Fatalf("no card in %+v", root)
	}
	wantCard := []fieldView{
		{vault.FieldText, "Card type", "Visa"},
		{vault.FieldPassword, "Card number", "4111 1111 1111 1111"},
		{vault.FieldText, "Expiry", "07/31"},
		{vault.FieldPIN, "CVV", "123"},
		{vault.FieldText, "Name on card", "Mock Holder"},
	}
	if !reflect.DeepEqual(fieldList(card), wantCard) || !card.Fields[1].IsHidden() || !card.Fields[3].IsHidden() {
		t.Fatalf("card fields %+v", fieldList(card))
	}
	ssh := root["Mock SSH"] // its folder ID is unknown → the import folder itself
	if ssh == nil || len(ssh.Fields) != 2 || ssh.Fields[0].Key == nil || !strings.Contains(ssh.Fields[0].Key.Value, "mock-sierra") ||
		ssh.Fields[1].Kind != vault.FieldText || ssh.Fields[1].Label != "Public key" || ssh.Fields[1].IsHidden() {
		t.Fatalf("ssh %+v", root)
	}
	if root["example.com"] == nil {
		t.Fatal("no-name login should be named after its domain")
	}
}

func TestBitwardenProtected(t *testing.T) {
	plain := readFixture(t, "bitwarden.json")
	for name, k := range map[string]bwKDF{"pbkdf2": fastPBKDF2, "argon2id": fastArgon2} {
		t.Run(name, func(t *testing.T) {
			tv := newVault(t)
			path := protectedFile(t, protect(t, plain, "mock file pässword", k))

			// No password yet → IM3.
			pv := mustPreview(t, tv.s, req(path, FormatBitwarden, ""))
			if !pv.NeedsPassword || !pv.PasswordProtected || pv.Counts.Items != 0 {
				t.Fatalf("%+v", pv)
			}
			_, err := RunPreview(tv.s, req(path, FormatBitwarden, "wrong password"))
			wantErr(t, err, ErrWrongFilePassword)
			_, err = RunCommit(tv.s, req(path, FormatBitwarden, ""), pv.FileSHA256)
			wantErr(t, err, ErrWrongFilePassword)

			pv, res := mustImport(t, tv.s, req(path, FormatBitwarden, "mock file pässword"))
			checkBitwardenResult(t, tv, pv, res, true)
		})
	}
}

// Every failure after the KDF is the same error: wrong password, bad MAC,
// bad ciphertext, bad padding under a valid MAC.
func TestBitwardenTampered(t *testing.T) {
	tv := newVault(t)
	plain := readFixture(t, "bitwarden.json")
	flip := func(field string, part int) map[string]any {
		doc := protect(t, plain, "pw", fastPBKDF2)
		parts := strings.Split(strings.TrimPrefix(doc[field].(string), "2."), "|")
		b, _ := base64.StdEncoding.DecodeString(parts[part])
		b[0] ^= 1
		parts[part] = base64.StdEncoding.EncodeToString(b)
		doc[field] = "2." + strings.Join(parts, "|")
		return doc
	}
	for name, doc := range map[string]map[string]any{
		"data mac": flip("data", 2), "data ct": flip("data", 1), "data iv": flip("data", 0),
		"check mac": flip("encKeyValidation_DO_NOT_EDIT", 2),
	} {
		_, err := RunPreview(tv.s, req(protectedFile(t, doc), FormatBitwarden, "pw"))
		if err != ErrWrongFilePassword { //nolint:errorlint // must be exactly the one error
			t.Errorf("%s: %v", name, err)
		}
	}

	// Bad padding under a valid MAC (only someone with the key can make it).
	doc := protect(t, plain, "pw", fastPBKDF2)
	f := &bwFile{Salt: doc["salt"].(string), KDFType: ptr(bwKDFPBKDF2), KDFIterations: ptr(1000)}
	key, _ := deriveFileKey(f, []byte("pw"))
	_, macKey, _ := stretch(key)
	iv := make([]byte, 16)
	ct := bytes.Repeat([]byte{0x42}, 32) // random-looking ciphertext → garbage padding
	m := hmac.New(sha256.New, macKey)
	m.Write(iv)
	m.Write(ct)
	b := base64.StdEncoding.EncodeToString
	doc["data"] = "2." + b(iv) + "|" + b(ct) + "|" + b(m.Sum(nil))
	if _, err := RunPreview(tv.s, req(protectedFile(t, doc), FormatBitwarden, "pw")); err != ErrWrongFilePassword { //nolint:errorlint // exact
		t.Fatalf("bad padding: %v", err)
	}
}

func ptr(i int) *int { return &i }

// KDF parameters over the limits are refused BEFORE any KDF runs.
func TestBitwardenKDFLimits(t *testing.T) {
	tv := newVault(t)
	runs := 0
	kdfHook = func() { runs++ }
	t.Cleanup(func() { kdfHook = nil })
	base := protect(t, []byte(`{"encrypted":false,"folders":[],"items":[]}`), "pw", fastPBKDF2)
	runs = 0
	for name, over := range map[string]map[string]any{
		"pbkdf2 iterations": {"kdfType": 0, "kdfIterations": 2_000_001},
		"pbkdf2 zero":       {"kdfType": 0, "kdfIterations": 0},
		"argon2 memory":     {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 1025, "kdfParallelism": 4},
		"argon2 iterations": {"kdfType": 1, "kdfIterations": 21, "kdfMemory": 64, "kdfParallelism": 4},
		"argon2 threads":    {"kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 17},
		"unknown kdf":       {"kdfType": 7, "kdfIterations": 3},
	} {
		doc := map[string]any{}
		for k, v := range base {
			doc[k] = v
		}
		for k, v := range over {
			doc[k] = v
		}
		_, err := RunPreview(tv.s, req(protectedFile(t, doc), FormatBitwarden, "pw"))
		if err != ErrKDFLimits { //nolint:errorlint // exact
			t.Errorf("%s: %v", name, err)
		}
	}
	if runs != 0 {
		t.Fatalf("KDF ran %d times", runs)
	}
	// Limits themselves are accepted (only checked, not run: 2,000,000 would be slow).
	f := &bwFile{KDFType: ptr(bwKDFArgon2id), KDFIterations: ptr(0)}
	if _, err := deriveFileKey(f, nil); err == nil {
		t.Fatal("missing argon2 memory accepted")
	}
}

func TestBitwardenRestricted(t *testing.T) {
	tv := newVault(t)
	doc := `{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.AAAA|AAAA|AAAA","folders":[],"items":[]}`
	_, err := RunPreview(tv.s, req(writeTemp(t, "r.json", []byte(doc)), FormatBitwarden, ""))
	wantErr(t, err, ErrRestricted)
	wantCode(t, err, CodeRestricted)
}

func TestBitwardenMalformed(t *testing.T) {
	tv := newVault(t)
	for name, doc := range map[string]string{
		"duplicate key":        `{"encrypted":false,"items":[],"items":[]}`,
		"duplicate key case":   `{"encrypted":false,"items":[],"Items":[]}`,
		"no items":             `{"encrypted":false,"folders":[]}`,
		"no encrypted flag":    `{"items":[]}`,
		"two values":           `{"encrypted":false,"items":[]} {}`,
		"item not object":      `{"encrypted":false,"items":[1]}`,
		"type as string":       `{"encrypted":false,"items":[{"type":"1"}]}`,
		"protected bad salt":   `{"encrypted":true,"passwordProtected":true,"salt":"","kdfType":0,"kdfIterations":1,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","data":"2.a|b|c"}`,
		"protected bad encstr": `{"encrypted":true,"passwordProtected":true,"salt":"c2FsdA==","kdfType":0,"kdfIterations":1,"encKeyValidation_DO_NOT_EDIT":"0.abc","data":"2.a|b|c"}`,
		"inner encrypted": func() string {
			return string(toJSON(t, protect(t, []byte(`{"encrypted":true,"items":[]}`), "pw", fastPBKDF2)))
		}(),
	} {
		_, err := RunPreview(tv.s, req(writeTemp(t, "m.json", []byte(doc)), FormatBitwarden, "pw"))
		wantCode(t, err, CodeFormat)
		_ = name
	}
}

func TestParseEncString(t *testing.T) {
	b := base64.StdEncoding.EncodeToString
	good := "2." + b(make([]byte, 16)) + "|" + b(make([]byte, 32)) + "|" + b(make([]byte, 32))
	if _, err := parseEncString(good); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "2.", "1." + good[2:], "2.a|b", good + "|x",
		"2." + b(make([]byte, 15)) + "|" + b(make([]byte, 32)) + "|" + b(make([]byte, 32)),
		"2." + b(make([]byte, 16)) + "|" + b(make([]byte, 31)) + "|" + b(make([]byte, 32)),
		"2." + b(make([]byte, 16)) + "|" + b(make([]byte, 32)) + "|" + b(make([]byte, 31)),
		"2." + b(make([]byte, 16)) + "||" + b(make([]byte, 32)),
	} {
		if _, err := parseEncString(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
