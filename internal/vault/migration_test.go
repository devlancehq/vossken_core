package vault

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// bs is a single backslash. JSON escapes in test inputs are built with it so
// no tool or editor can turn them into the plain characters by accident.
const bs = "\\"

// Unknown top-level keys of a schema-1 record are kept (value bytes exact,
// original order, after the known keys) and the record stays editable.
func TestExtraTopLevelKeysKept(t *testing.T) {
	v, _ := mustCreate(t)
	escapedKey := `"x` + bs + `u0041"` // the key "xA", written with an escape
	extras := `,"tags":[ "a",  "b" ],"Name":"wrong case is a different key",` + escapedKey + `:{"n":1}`
	pt := `{"schema":1,"kind":"item","name":"real name","folderId":null,"createdAt":"2026-01-01T00:00:00Z",` +
		`"fields":[{"id":"k1","kind":"text","label":"L","value":"v","hidden":false}]` + extras + `}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	if rec.Kind != RecordItem || rec.Item.Name != "real name" {
		t.Fatalf("kind %v name %q", rec.Kind, rec.Item.Name)
	}

	sr2, err := v.UpdateItem(dev1, rec, Item{Name: "edited", Fields: rec.Item.Fields})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":1,"kind":"item","name":"edited","folderId":null,"createdAt":"2026-01-01T00:00:00Z",` +
		`"fields":[{"id":"k1","kind":"text","label":"L","value":"v","hidden":false}]` + extras + `}`
	if got := string(plaintextOf(t, v, sr2)); got != want {
		t.Fatalf("after edit:\n%s\nwant\n%s", got, want)
	}
	// And after a second edit.
	sr3, err := v.UpdateItem(dev2, mustOpen(t, v, sr2), Item{Name: "again"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, sr3)); !strings.HasSuffix(got, `"fields":[]`+extras+`}`) {
		t.Fatalf("extras lost on second edit: %s", got)
	}

	// Folders too.
	fpt := `{"schema":1,"kind":"folder","name":"F","parentId":null,"createdAt":"2026-01-01T00:00:00Z","color":"red"}`
	frec := mustOpen(t, v, sealPlaintext(t, v, fpt))
	fsr, err := v.UpdateFolder(dev1, frec, Folder{Name: "G"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, fsr)); got != `{"schema":1,"kind":"folder","name":"G","parentId":null,"createdAt":"2026-01-01T00:00:00Z","color":"red"}` {
		t.Fatalf("folder after edit: %s", got)
	}
}

// Known keys are matched exactly. encoding/json would match "NAME" to the
// name field case-insensitively and let it override "name".
func TestKnownKeysMatchedExactly(t *testing.T) {
	v, _ := mustCreate(t)
	pt := `{"schema":1,"kind":"item","name":"right","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[],"NAME":"wrong"}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	if rec.Kind != RecordItem || rec.Item.Name != "right" {
		t.Fatalf("got kind %v name %q", rec.Kind, rec.Item.Name)
	}
	// A field with a duplicate key is unknown (ambiguous), never "last wins".
	dup := `{"id":"a","kind":"text","label":"l","value":"one","value":"two","hidden":false}`
	f := decodeField(json.RawMessage(dup))
	if !f.IsUnknown() || f.Value != "" {
		t.Fatalf("duplicate-key field decoded as known: %+v", f)
	}
	// Invalid UTF-8 inside a string is refused, not turned into U+FFFD.
	if _, err := decodeString(json.RawMessage("\"a\xffb\"")); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

// Schema-1 fixture: sealed records with their exact plaintext and decoded
// result. Every later version must open them the same way. Regenerate only when
// adding a fixture for a new schema, never to make a failing test pass:
//
//	go test -tags sqlite_omit_load_extension ./internal/vault -run TestSchema1Fixture -update-fixtures

var updateFixtures = flag.Bool("update-fixtures", false, "regenerate testdata fixtures")

const schema1FixturePath = "testdata/records_schema1.json"

type fixtureFile struct {
	Comment   string          `json:"_comment"`
	Password  string          `json:"password"`
	SecretKey string          `json:"secretKey"`
	VaultID   string          `json:"vaultId"`
	KDF       fixtureKDF      `json:"kdf"`
	Wrapped   string          `json:"wrappedAccountKey"`
	Rev       uint64          `json:"rev"`
	Records   []fixtureRecord `json:"records"`
}

type fixtureKDF struct {
	Alg       string `json:"alg"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Salt      string `json:"salt"`
}

type fixtureRecord struct {
	Desc       string          `json:"desc"`
	ID         string          `json:"id"`
	VV         string          `json:"vv"`
	Deleted    bool            `json:"deleted"`
	ModifiedAt string          `json:"modifiedAt"`
	ModifiedBy string          `json:"modifiedBy"`
	WrappedKey string          `json:"wrappedKey"`
	Blob       string          `json:"blob"`
	Plaintext  string          `json:"plaintext"`
	Decoded    json.RawMessage `json:"decoded"`
}

// summary is a stable, comparable view of a decoded record.
func summary(rec *Record) json.RawMessage {
	type fieldSum struct {
		ID, Kind, Label, Value    string
		Hidden, IsHidden, Unknown bool
	}
	s := map[string]any{"kind": [...]string{"", "item", "folder", "tombstone", "unsupported"}[rec.Kind]}
	if it := rec.Item; it != nil {
		var fs []fieldSum
		for _, f := range it.Fields {
			fs = append(fs, fieldSum{f.ID, f.Kind, f.Label, f.Value, f.Hidden, f.IsHidden(), f.IsUnknown()})
		}
		var extra []string
		for _, m := range it.extra {
			extra = append(extra, string(m.rawKey)+":"+string(m.value))
		}
		s["item"] = map[string]any{"name": it.Name, "folderId": it.FolderID, "createdAt": it.CreatedAt,
			"conflictOf": it.ConflictOf, "fields": fs, "extra": extra}
	}
	if f := rec.Folder; f != nil {
		var extra []string
		for _, m := range f.extra {
			extra = append(extra, string(m.rawKey)+":"+string(m.value))
		}
		s["folder"] = map[string]any{"name": f.Name, "parentId": f.ParentID, "createdAt": f.CreatedAt, "extra": extra}
	}
	b, _ := json.Marshal(s)
	return b
}

func TestSchema1Fixture(t *testing.T) {
	if *updateFixtures {
		writeSchema1Fixture(t)
	}
	raw, err := os.ReadFile(schema1FixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var fx fixtureFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	salt, _ := hex.DecodeString(fx.KDF.Salt)
	wrapped, _ := hex.DecodeString(fx.Wrapped)
	v, err := Open(Header{VaultID: fx.VaultID, Rev: fx.Rev, WrappedAccountKey: wrapped,
		KDF: crypto.KDFParams{Alg: fx.KDF.Alg, Time: fx.KDF.Time, MemoryKiB: fx.KDF.MemoryKiB, Threads: fx.KDF.Threads, Salt: salt}})
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.ParseSecretKey([]byte(fx.SecretKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Unlock([]byte(fx.Password), sk); err != nil {
		t.Fatal(err)
	}
	if len(fx.Records) < 8 {
		t.Fatalf("fixture has only %d records", len(fx.Records))
	}
	kinds := map[string]int{}
	for _, fr := range fx.Records {
		vv, err := ParseVersionVector([]byte(fr.VV))
		if err != nil {
			t.Fatalf("%s: %v", fr.Desc, err)
		}
		wk, _ := hex.DecodeString(fr.WrappedKey)
		blob, _ := hex.DecodeString(fr.Blob)
		sr := SealedRecord{Meta: RecordMeta{ID: fr.ID, VersionVector: vv, Deleted: fr.Deleted,
			ModifiedAt: fr.ModifiedAt, ModifiedBy: fr.ModifiedBy}, WrappedKey: wk, Blob: blob}
		rec, err := v.OpenRecord(sr)
		if err != nil {
			t.Fatalf("%s: %v", fr.Desc, err)
		}
		if got := string(plaintextOf(t, v, sr)); got != fr.Plaintext {
			t.Fatalf("%s: plaintext\n%s\nwant\n%s", fr.Desc, got, fr.Plaintext)
		}
		var want bytes.Buffer
		if err := json.Compact(&want, fr.Decoded); err != nil {
			t.Fatal(err)
		}
		if got := summary(rec); string(got) != want.String() {
			t.Fatalf("%s: decoded\n%s\nwant\n%s", fr.Desc, got, want.String())
		}
		var k struct{ Kind string }
		_ = json.Unmarshal(fr.Decoded, &k)
		kinds[k.Kind]++
		// Every decodable item / folder must still be editable.
		switch rec.Kind {
		case RecordItem:
			if _, err := v.UpdateItem(dev1, rec, Item{Name: "edit", FolderID: rec.Item.FolderID}); err != nil {
				t.Fatalf("%s: edit: %v", fr.Desc, err)
			}
		case RecordFolder:
			if _, err := v.UpdateFolder(dev1, rec, Folder{Name: "edit"}); err != nil {
				t.Fatalf("%s: edit: %v", fr.Desc, err)
			}
		}
	}
	for _, k := range []string{"item", "folder", "tombstone", "unsupported"} {
		if kinds[k] == 0 {
			t.Errorf("fixture has no %s record", k)
		}
	}

	// A few hand-checked facts, so the fixture can't silently pin a bug.
	byDesc := map[string]fixtureRecord{}
	for _, fr := range fx.Records {
		byDesc[fr.Desc] = fr
	}
	all := byDesc["item with every field kind"].Plaintext
	for _, want := range []string{`"kind":"password","label":"Password","value":"pa55<&>word","hidden":true`,
		`"kind":"note","label":"Note","value":"line1\nline2","hidden":false`, `"createdAt":"2026-11-25T10:00:00Z"`} {
		if !strings.Contains(all, want) {
			t.Errorf("every-kind item lacks %s", want)
		}
	}
	if byDesc["tombstone"].Plaintext != `{"deleted":true}` || !byDesc["tombstone"].Deleted {
		t.Error("tombstone fixture wrong")
	}
}

// writeSchema1Fixture builds the fixture with the current code.
func writeSchema1Fixture(t *testing.T) {
	t.Helper()
	fixClock(t, time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	password := "fixture password schema 1"
	v, sk, err := Create([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	display, _ := crypto.FormatSecretKey(sk)
	h := v.Header()

	var recs []fixtureRecord
	add := func(desc string, sr SealedRecord) {
		rec := mustOpen(t, v, sr)
		recs = append(recs, fixtureRecord{
			Desc: desc, ID: sr.Meta.ID, VV: sr.Meta.VersionVector.String(), Deleted: sr.Meta.Deleted,
			ModifiedAt: sr.Meta.ModifiedAt, ModifiedBy: sr.Meta.ModifiedBy,
			WrappedKey: hex.EncodeToString(sr.WrappedKey), Blob: hex.EncodeToString(sr.Blob),
			Plaintext: string(plaintextOf(t, v, sr)), Decoded: summary(rec),
		})
	}
	must := func(sr SealedRecord, err error) SealedRecord {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return sr
	}

	folder := must(v.NewFolder(dev1, Folder{Name: "Work"}))
	add("folder", folder)
	fid := folder.Meta.ID
	add("subfolder", must(v.NewFolder(dev1, Folder{Name: "Dev", ParentID: &fid})))

	every := must(v.NewItem(dev1, Item{Name: "Every kind", FolderID: &fid, Fields: []Field{
		{Kind: FieldText, Label: "Text", Value: "plain"},
		{Kind: FieldUsername, Label: "User", Value: "sam"},
		{Kind: FieldEmail, Label: "Email", Value: "mo@example.com"},
		{Kind: FieldPhone, Label: "Phone", Value: "+49 30 1234567"},
		{Kind: FieldURL, Label: "URL", Value: "https://example.com/?a=1&b=<2>"},
		{Kind: FieldDate, Label: "Date", Value: "2026-11-25"},
		{Kind: FieldNote, Label: "Note", Value: "line1\nline2", Hidden: false},
		{Kind: FieldPassword, Label: "Password", Value: "pa55<&>word", Hidden: false},
		{Kind: FieldPIN, Label: "PIN", Value: "1234"},
		{Kind: FieldKey, Label: "API key", Key: &KeyValue{Value: "sk_test_abc"}},
		{Kind: FieldKey, Label: "Private key", Key: &KeyValue{Value: testOpenSSHKey("ssh-ed25519"), FileName: "id_ed25519"}},
		{Kind: FieldKey, Label: "Binary key", Key: &KeyValue{Value: "lQH/AA==", Encoding: "base64", FileName: "key.bin"}},
		{Kind: FieldTOTP, Label: "2FA", TOTP: &TOTPValue{Secret: "jbsw y3dp ehpk 3pxp", Issuer: "Example", Account: "sam"}},
		{Kind: FieldWalletWords, Label: "Wallet words",
			Value: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
		{Kind: FieldText, Label: "Hidden text", Value: "secret note", Hidden: true},
		{Kind: FieldText, Label: "Unicode", Value: "café 日本 🔑"},
	}}))
	add("item with every field kind", every)

	fixClock(t, time.Date(2026, 11, 26, 9, 30, 15, 987654321, time.UTC))
	edited := must(v.UpdateItem(dev2, mustOpen(t, v, every), Item{Name: "Every kind (edited by dev2)", FolderID: &fid,
		Fields: mustOpen(t, v, every).Item.Fields}))
	add("item edited on a second device", edited)

	add("item with unknown fields and extra keys", sealPlaintext(t, v,
		`{"schema":1,"kind":"item","name":"Bank","folderId":null,"createdAt":"2026-11-25T10:00:00Z","fields":[`+
			`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},`+
			`{"id":"u1", "kind":"hologram","label":"<2FA>","secret":"JBSW`+bs+`u0059"},`+
			`{"id":"k2","kind":"password","label":"PW","value":"x","hidden":false}],"tags":["bank"]}`))
	add("item with a passkey", sealPlaintext(t, v,
		`{"schema":1,"kind":"item","name":"GitHub","folderId":null,"createdAt":"2026-11-25T10:00:00Z","fields":[`+
			`{"id":"p1","kind":"passkey","label":"Passkey","value":`+testPasskeyValue(1)+`,"hidden":false}]}`))
	add("conflict copy", sealPlaintext(t, v,
		`{"schema":1,"kind":"item","name":"Mail (conflict copy)","folderId":null,"createdAt":"2026-11-25T10:00:00Z",`+
			`"conflictOf":"`+every.Meta.ID+`","fields":[]}`))
	add("folder with extra key", sealPlaintext(t, v,
		`{"schema":1,"kind":"folder","name":"Colored","parentId":null,"createdAt":"2026-11-25T10:00:00Z","color":"red"}`))

	gone := must(v.NewItem(dev1, Item{Name: "to delete"}))
	add("tombstone", must(v.DeleteRecord(dev1, mustOpen(t, v, gone))))
	add("unsupported schema 2", sealPlaintext(t, v, `{"schema":2,"kind":"item","name":"from the future"}`))

	fx := fixtureFile{
		Comment: "SYNTHETIC TEST DATA — no real secrets: fixed public inputs / throwaway test vault. Generated by us (TestSchema1Fixture -update-fixtures) with the schema-1 code of 2026-12-25. " +
			"Every later Vossken version must open these records identically. Do not regenerate to fix a failing test.",
		Password: password, SecretKey: string(display), VaultID: h.VaultID, Rev: h.Rev,
		Wrapped: hex.EncodeToString(h.WrappedAccountKey),
		KDF:     fixtureKDF{h.KDF.Alg, h.KDF.Time, h.KDF.MemoryKiB, h.KDF.Threads, hex.EncodeToString(h.KDF.Salt)},
		Records: recs,
	}
	out, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(schema1FixturePath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d records)", schema1FixturePath, len(recs))
}
