package vault

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// testOpenSSHKey builds a SYNTHETIC openssh-key-v1 container whose public
// key blob has the given type. It holds NO real key material.
func testOpenSSHKey(keyType string) string {
	str := func(b []byte) []byte {
		out := binary.BigEndian.AppendUint32(nil, uint32(len(b)))
		return append(out, b...)
	}
	var raw []byte
	raw = append(raw, "openssh-key-v1\x00"...)
	raw = append(raw, str([]byte("none"))...)
	raw = append(raw, str([]byte("none"))...)
	raw = append(raw, str(nil)...)
	raw = binary.BigEndian.AppendUint32(raw, 1)
	raw = append(raw, str(append(str([]byte(keyType)), str([]byte("test-public-bytes"))...))...)
	raw = append(raw, str([]byte("test-private-section"))...)
	b64 := base64.StdEncoding.EncodeToString(raw)
	var body strings.Builder
	for len(b64) > 70 {
		body.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	body.WriteString(b64 + "\n")
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + body.String() + "-----END OPENSSH PRIVATE KEY-----\n"
}

// SYNTHETIC: base64 of an ASCII placeholder string, not a key.
const testPasskeyPrivateKey = "TUlHSEFnRUFNQk1HQnlxR1NNNDlBZ0VHQ0NxR1NNNDlBd0VIQkcwd2F3SUJBUVFn"

// testPasskeyValue returns a passkey value object with version v.
func testPasskeyValue(v int) string {
	return `{"v":` + itoa(v) + `,"credentialId":"Y3JlZC1pZA","rpId":"github.com","userHandle":"dXNlcg",` +
		`"userName":"sam","userDisplayName":"Sam","alg":-7,"privateKey":"` + testPasskeyPrivateKey + `",` +
		`"createdAt":"2026-11-25T10:00:00Z","ext":{}}`
}

// ---------------------------------------------------------------------------
// TOTP

// RFC 6238 Appendix B: 8 digits, period 30, ASCII keys of 20 / 32 / 64 bytes.
func TestTOTPRFC6238Vectors(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	secrets := map[string]string{
		"SHA1":   enc.EncodeToString([]byte("12345678901234567890")),
		"SHA256": enc.EncodeToString([]byte("12345678901234567890123456789012")),
		"SHA512": enc.EncodeToString([]byte("1234567890123456789012345678901234567890123456789012345678901234")),
	}
	vectors := []struct {
		unix                 int64
		sha1, sha256, sha512 string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	}
	for _, v := range vectors {
		for alg, want := range map[string]string{"SHA1": v.sha1, "SHA256": v.sha256, "SHA512": v.sha512} {
			tv := &TOTPValue{Secret: secrets[alg], Algorithm: alg, Digits: 8, Period: 30}
			code, remaining, err := tv.Code(time.Unix(v.unix, 0))
			if err != nil || code != want {
				t.Errorf("%s at %d: got %s (%v), want %s", alg, v.unix, code, err, want)
			}
			if remaining != int(30-v.unix%30) {
				t.Errorf("remaining %d at %d", remaining, v.unix)
			}
		}
	}
	// 6 digits = last 6 of the 8-digit code (leading zeros kept).
	tv := &TOTPValue{Secret: secrets["SHA1"], Algorithm: "SHA1", Digits: 6, Period: 30}
	if code, _, _ := tv.Code(time.Unix(1111111109, 0)); code != "081804" {
		t.Errorf("6-digit code %s", code)
	}
}

func TestParseOTPAuthURI(t *testing.T) {
	got, err := ParseOTPAuthURI("otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example")
	if err != nil {
		t.Fatal(err)
	}
	want := TOTPValue{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30, Issuer: "Example", Account: "alice@google.com"}
	if *got != want {
		t.Fatalf("got %+v", got)
	}
	got, err = ParseOTPAuthURI("OTPAUTH://TOTP/ACME%20Co:john.doe%40email.com?secret=jbswy3dpehpk3pxp====&issuer=ACME%20Corp&algorithm=sha256&digits=8&period=60&image=x")
	if err != nil {
		t.Fatal(err)
	}
	if got.Issuer != "ACME Corp" || got.Account != "john.doe@email.com" || got.Algorithm != "SHA256" ||
		got.Digits != 8 || got.Period != 60 || got.Secret != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("got %+v", got)
	}
	for _, bad := range []string{
		"otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
		"https://example.com/?secret=JBSWY3DPEHPK3PXP",
		"otpauth://totp/x",
		"otpauth://totp/x?secret=not-base32!",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=abc",
		"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=999",
	} {
		if _, err := ParseOTPAuthURI(bad); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Wallet words

// A phrase pasted with any spacing is stored with single spaces, as typed otherwise.
func TestWalletWordsNormalized(t *testing.T) {
	for in, want := range map[string]string{
		"  Abandon\tability\r\nable\n": "Abandon ability able",
		"あいこくしん\u3000あいさつ\u3000あいだ":    "あいこくしん あいさつ あいだ",
		" \n ": "",
	} {
		f, err := normalizeField(Field{Kind: FieldWalletWords, Value: in})
		if err != nil || f.Value != want || !f.Hidden || !f.IsHidden() {
			t.Errorf("%q: %+v %v, want %q", in, f, err, want)
		}
	}
}

// ---------------------------------------------------------------------------
// Key

func TestNormalizeKey(t *testing.T) {
	binary := base64.StdEncoding.EncodeToString([]byte{0x95, 0x01, 0xff, 0x00})
	for name, tt := range map[string]struct {
		in   KeyValue
		size int
	}{
		"API key":            {KeyValue{Value: "sk_test_abc"}, 11},
		"kept exactly":       {KeyValue{Value: " a\r\n", Encoding: "text"}, 4},
		"empty":              {KeyValue{}, 0},
		"text file":          {KeyValue{Value: testOpenSSHKey("ssh-ed25519"), FileName: "id_ed25519"}, len(testOpenSSHKey("ssh-ed25519"))},
		"binary file":        {KeyValue{Value: binary, Encoding: "base64", FileName: "signing key.p12"}, 4},
		"exactly 64 KiB":     {KeyValue{Value: strings.Repeat("a", 64*1024)}, 64 * 1024},
		"longest file name":  {KeyValue{FileName: strings.Repeat("n", 255)}, 0},
		"file name with dot": {KeyValue{FileName: "..key"}, 0},
	} {
		k, err := normalizeKey(&tt.in)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		want := tt.in
		if want.Encoding == "" {
			want.Encoding = "text"
		}
		if *k != want || k.Size() != tt.size {
			t.Errorf("%s: changed, or size %d, want %d", name, k.Size(), tt.size)
		}
	}
	for name, in := range map[string]*KeyValue{
		"bad encoding":       {Value: "x", Encoding: "hex"},
		"bad base64":         {Value: "!!", Encoding: "base64"},
		"base64 line break":  {Value: "S0VZ\nOQ==", Encoding: "base64"},
		"over 64 KiB":        {Value: strings.Repeat("a", 64*1024+1)},
		"invalid UTF-8":      {Value: "a\xffb"},
		"path up":            {FileName: "../id"},
		"dot dot":            {FileName: ".."},
		"dot":                {FileName: "."},
		"absolute path":      {FileName: "/etc/x"},
		"Windows path":       {FileName: `C:\x`},
		"NUL in name":        {FileName: "a\x00b"},
		"invalid UTF-8 name": {FileName: "a\xffb"},
		"long file name":     {FileName: strings.Repeat("n", 256)},
		"missing struct":     nil,
	} {
		_, err := normalizeKey(in)
		if CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ---------------------------------------------------------------------------
// Parts: reveal / copy rules

func TestPartPolicies(t *testing.T) {
	tv, _ := normalizeTOTP(&TOTPValue{Secret: "JBSWY3DPEHPK3PXP"})
	fields := map[string]Field{
		"key":   {Kind: FieldKey, Key: &KeyValue{Value: "K", Encoding: "text", FileName: "id"}},
		"totp":  {Kind: FieldTOTP, TOTP: tv},
		"words": {Kind: FieldWalletWords, Value: "one two"},
		"pw":    {Kind: FieldPassword, Value: "PW"},
		"text":  {Kind: FieldText, Value: "T"},
		"pass":  decodeField(json.RawMessage(`{"id":"p","kind":"passkey","label":"","value":` + testPasskeyValue(1) + `,"hidden":false}`)),
		"unk":   decodeField(json.RawMessage(`{"id":"u","kind":"hologram","label":"","value":"X","hidden":false}`)),
	}
	type c struct {
		field, part  string
		reveal, copy bool
		hidden       bool
	}
	cases := []c{
		{"key", "value", true, true, true}, {"key", "fileName", true, true, false}, {"key", "encoding", false, false, false},
		{"totp", "secret", true, true, true}, {"totp", "issuer", true, true, false},
		{"words", "value", true, false, true},
		{"pw", "value", true, true, true}, {"text", "value", true, true, false},
		{"pass", "privateKey", false, false, false}, {"pass", "rpId", true, false, false}, {"pass", "credentialId", false, false, false},
		{"unk", "value", false, false, false}, {"key", "nonsense", false, false, false},
	}
	for _, tc := range cases {
		f := fields[tc.field]
		_, rerr := f.Reveal(tc.part)
		_, cerr := f.Copy(tc.part)
		p, _ := f.Policy(tc.part)
		if (rerr == nil) != tc.reveal || (cerr == nil) != tc.copy || p.Hidden != tc.hidden {
			t.Errorf("%s.%s: reveal %v copy %v hidden %v", tc.field, tc.part, rerr == nil, cerr == nil, p.Hidden)
		}
		if rerr != nil && !errors.Is(rerr, ErrPartRefused) {
			t.Errorf("%s.%s: %v", tc.field, tc.part, rerr)
		}
	}
	if s, _ := fields["words"].Reveal("value"); s != "one two" {
		t.Error("wallet words reveal")
	}
}

// ---------------------------------------------------------------------------
// Passkey

func TestPasskeyField(t *testing.T) {
	v, _ := mustCreate(t)
	pkField := `{"id":"p1","kind":"passkey","label":"Passkey","value":` + testPasskeyValue(1) + `,"hidden":false}`
	pt := `{"schema":1,"kind":"item","name":"GitHub","folderId":null,"createdAt":"2026-11-25T10:00:00Z","fields":[` +
		`{"id":"k1","kind":"username","label":"User","value":"sam","hidden":false},` + pkField + `]}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	f := rec.Item.Fields[1]
	if f.Passkey == nil || !f.IsReadOnly() || f.IsUnknown() || f.Summary() != "Passkey · github.com" {
		t.Fatalf("passkey field: %+v", f)
	}
	// The private key is not kept anywhere in the decoded field.
	if dump, _ := json.Marshal(f.Passkey); bytes.Contains(dump, []byte(testPasskeyPrivateKey)) {
		t.Fatal("passkey private key kept in PasskeyInfo")
	}
	// Edits of other fields keep the passkey byte-for-byte; it can't be edited or added.
	sr2, err := v.UpdateItem(dev1, rec, Item{Name: "GitHub!", Fields: []Field{rec.Item.Fields[0]}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, sr2)); !strings.Contains(got, pkField) {
		t.Fatalf("passkey changed:\n%s", got)
	}
	if _, err := v.UpdateItem(dev1, rec, Item{Name: "x", Fields: []Field{f}}); !errors.Is(err, ErrFieldReadOnly) {
		t.Fatalf("passkey sent back: %v", err)
	}
	if _, err := v.NewItem(dev1, Item{Name: "x", Fields: []Field{{Kind: FieldPasskey}}}); !errors.Is(err, ErrFieldReadOnly) {
		t.Fatalf("new passkey: %v", err)
	}
	// Unknown v / wrong alg / missing parts → unknown field (read-only, hidden).
	for _, bad := range []string{testPasskeyValue(2), strings.Replace(testPasskeyValue(1), `"alg":-7`, `"alg":-8`, 1),
		strings.Replace(testPasskeyValue(1), `,"ext":{}`, ``, 1), strings.Replace(testPasskeyValue(1), `"ext":{}`, `"ext":[]`, 1),
		strings.Replace(testPasskeyValue(1), testPasskeyPrivateKey, "not base64!", 1)} {
		uf := decodeField(json.RawMessage(`{"id":"p","kind":"passkey","label":"","value":` + bad + `,"hidden":false}`))
		if !uf.IsUnknown() || uf.Passkey != nil {
			t.Errorf("not unknown: %s", bad[:30])
		}
	}
}

// ---------------------------------------------------------------------------
// Structured round trip, strict decoding, summaries

func TestStructuredRoundTrip(t *testing.T) {
	v, _ := mustCreate(t)
	in := Item{Name: "All", Fields: []Field{
		{Kind: FieldKey, Label: "Key", Key: &KeyValue{Value: testOpenSSHKey("ssh-ed25519"), FileName: "id_ed25519"}},
		{Kind: FieldTOTP, Label: "2FA", TOTP: &TOTPValue{Secret: "jbsw y3dp ehpk 3pxp", Issuer: "Ex"}},
		{Kind: FieldKey, Label: "API key", Key: &KeyValue{Value: "sk_test"}},
		{Kind: FieldWalletWords, Label: "W", Value: "zoo  zoo"},
	}}
	sr, err := v.NewItem(dev1, in)
	if err != nil {
		t.Fatal(err)
	}
	pt := string(plaintextOf(t, v, sr))
	for _, want := range []string{
		`"kind":"key","label":"Key","value":{"value":"-----BEGIN OPENSSH PRIVATE KEY-----\n`,
		`"encoding":"text","fileName":"id_ed25519"},"hidden":true`,
		`"value":{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30,"issuer":"Ex"}`,
		`"kind":"key","label":"API key","value":{"value":"sk_test","encoding":"text"},"hidden":true`,
		`"kind":"walletWords","label":"W","value":"zoo zoo","hidden":true`,
	} {
		if !strings.Contains(pt, want) {
			t.Errorf("plaintext lacks %s", want)
		}
	}
	rec := mustOpen(t, v, sr)
	got := rec.Item.Fields
	if got[0].Key == nil || got[0].Key.FileName != "id_ed25519" || got[1].TOTP.Secret != "JBSWY3DPEHPK3PXP" ||
		got[2].Key == nil || got[2].Key.Value != "sk_test" || got[3].Value != "zoo zoo" {
		t.Fatalf("decoded: %+v", got)
	}
	if code, _, err := got[1].TOTP.Code(time.Unix(59, 0)); err != nil || len(code) != 6 {
		t.Fatalf("code %q %v", code, err)
	}
	// Edit keeps working (re-encode is stable).
	sr2, err := v.UpdateItem(dev1, rec, Item{Name: "All", Fields: got})
	if err != nil {
		t.Fatal(err)
	}
	if string(plaintextOf(t, v, sr2)) != pt {
		t.Fatal("re-encoding an unchanged item changed it")
	}
}

// Kinds that earlier test versions wrote. They are treated like kinds from a newer
// version: hidden, read-only and kept byte for byte.
func TestRetiredKindsKept(t *testing.T) {
	v, _ := mustCreate(t)
	fields := []string{
		`{"id":"a","kind":"apiKey","label":"A","value":"OLD-SECRET","hidden":true}`,
		`{"id":"b","kind":"privateKey","label":"B","value":{"key":"OLD-SECRET","encoding":"text","type":"other"},"hidden":true}`,
		`{"id":"c","kind":"card","label":"C","value":{"number":"4111","expiry":"","code":"","holder":""},"hidden":true}`,
		`{"id":"d","kind":"wallet","label":"D","value":{"network":"","seed":"OLD-SECRET","address":""},"hidden":true}`,
	}
	pt := `{"schema":1,"kind":"item","name":"Old","folderId":null,"createdAt":"2026-01-01T00:00:00Z","fields":[` +
		strings.Join(fields, ",") + `]}`
	rec := mustOpen(t, v, sealPlaintext(t, v, pt))
	for _, f := range rec.Item.Fields {
		if !f.IsUnknown() || !f.IsReadOnly() || !f.IsHidden() || len(f.Parts()) != 0 || f.Value != "" {
			t.Errorf("%s: %+v", f.Kind, f)
		}
		if _, err := normalizeField(Field{Kind: f.Kind, Value: "x"}); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%s: a new field was accepted: %v", f.Kind, err)
		}
	}
	sr, err := v.UpdateItem(dev1, rec, Item{Name: "Old"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(plaintextOf(t, v, sr)); got != pt {
		t.Fatalf("changed by an edit:\n%s", got)
	}
}

func TestStructuredStrictDecoding(t *testing.T) {
	field := func(kind, value string) Field {
		return decodeField(json.RawMessage(`{"id":"x","kind":"` + kind + `","label":"","value":` + value + `,"hidden":false}`))
	}
	ok := map[string]string{
		"key":         `{"value":"k","encoding":"text"}`,
		"totp":        `{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30}`,
		"walletWords": `"one two"`,
	}
	for k, v := range ok {
		if field(k, v).IsUnknown() {
			t.Errorf("%s: valid value decoded as unknown", k)
		}
	}
	bad := map[string][]string{
		"key": {`{"value":"k","encoding":"hex"}`, `{"value":"k"}`, `{"encoding":"text"}`,
			`{"value":"k","encoding":"text","x":1}`, `{"value":"!!","encoding":"base64"}`,
			`{"value":"k","encoding":"text","fileName":"../k"}`, `{"value":5,"encoding":"text"}`, `"string"`},
		"totp": {`{"secret":"jbswy3dpehpk3pxp","algorithm":"SHA1","digits":6,"period":30}`,
			`{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":7,"period":30}`,
			`{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6.0,"period":30}`,
			`{"secret":"JBSWY3DPEHPK3PXP","algorithm":"MD5","digits":6,"period":30}`,
			`{"secret":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30,"counter":1}`},
		"walletWords": {`["one","two"]`, `{"words":"one"}`},
		"text":        {`{"a":1}`, `5`, `null`},
	}
	for k, vs := range bad {
		for _, v := range vs {
			if f := field(k, v); !f.IsUnknown() {
				t.Errorf("%s %s: decoded as known", k, v)
			}
		}
	}
}

// Summaries and list subtitles never contain secret parts.
func TestStructuredSummariesHideSecrets(t *testing.T) {
	key := func(file string) Field {
		return Field{Kind: FieldKey, Key: &KeyValue{Value: "SECRET-KEY-MATERIAL", Encoding: "text", FileName: file}}
	}
	recs := []*Record{
		itemRec(rid(1), "key without a file", "", key(""), Field{Kind: FieldUsername, Value: "sam"}),
		itemRec(rid(2), "wallet", "", Field{Kind: FieldText, Value: ""}, key(""), Field{Kind: FieldWalletWords,
			Value: "legal winner thank year wave sausage worth useful legal winner thank yellow"}),
		itemRec(rid(3), "key", "", Field{Kind: FieldPassword, Value: "PWSECRET"}, key("id_ed25519")),
		itemRec(rid(4), "totp", "", Field{Kind: FieldTOTP, TOTP: &TOTPValue{Secret: "JBSWY3DPEHPK3PXP"}}),
		itemRec(rid(5), "empty visible skipped", "", Field{Kind: FieldUsername, Value: ""}, Field{Kind: FieldURL, Value: "https://x"}),
		itemRec(rid(6), "only empty", "", Field{Kind: FieldText, Value: ""}),
	}
	want := map[string]string{
		"key without a file": "sam", "wallet": "2 hidden fields", "key": "id_ed25519",
		"totp": "2FA code", "empty visible skipped": "https://x", "only empty": "",
	}
	tr := NewTree(recs)
	items, _ := tr.ListItems(nil)
	out, _ := json.Marshal(items)
	for _, s := range items {
		if s.Subtitle != want[s.Name] {
			t.Errorf("%s: %q want %q", s.Name, s.Subtitle, want[s.Name])
		}
	}
	for _, secret := range []string{"legal", "SECRET", "PWSECRET", "JBSWY3DP"} {
		if strings.Contains(string(out), secret) {
			t.Errorf("secret %q in list output: %s", secret, out)
		}
	}
}

func TestPreviewTOTP(t *testing.T) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	key := enc.EncodeToString([]byte("12345678901234567890"))
	at := time.Unix(1111111109, 0)
	// Setup key: defaults SHA1 / 6 / 30 s; spaces, dashes and lower case are fine.
	spaced := strings.ToLower(key[:4]) + " " + key[4:8] + "-" + key[8:]
	for _, in := range []string{key, spaced} {
		code, remaining, err := PreviewTOTP(in, at)
		if err != nil || code != "081804" || remaining != 30-int(1111111109%30) {
			t.Errorf("%q: %s %d %v", in, code, remaining, err)
		}
	}
	// otpauth:// URI with its own parameters.
	code, _, err := PreviewTOTP("otpauth://totp/X:a?secret="+key+"&digits=8&algorithm=SHA1", at)
	if err != nil || code != "07081804" {
		t.Errorf("uri: %s %v", code, err)
	}
	// Refused like a stored field.
	for _, bad := range []string{"", "not base32 !", "otpauth://hotp/X?secret=" + key, "otpauth://totp/X"} {
		if _, _, err := PreviewTOTP(bad, at); CodeOf(err) != CodeInvalidArgument {
			t.Errorf("%q: want INVALID_ARGUMENT, got %v", bad, err)
		}
	}
}
