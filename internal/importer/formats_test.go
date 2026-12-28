package importer

import (
	"reflect"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func TestChromeImport(t *testing.T) {
	tv := newVault(t)
	pv, res := mustImport(t, tv.s, req(fixturePath(t, "chrome.csv"), FormatChrome, ""))

	if pv.FolderName != "Imported from Chrome · 2026-12-12" || res.FolderName != pv.FolderName {
		t.Fatalf("folder name %q / %q", pv.FolderName, res.FolderName)
	}
	// 6 data rows: row 5 is empty (skipped); the duplicate of row 2 (row 6) is imported as it is.
	if pv.Counts != (Counts{Items: 5, Logins: 5}) || res.Added != 5 {
		t.Fatalf("counts %+v added %d", pv.Counts, res.Added)
	}
	if !reflect.DeepEqual(pv.Skipped, []RowReason{{Row: 5, Reason: skipEmpty}}) || pv.SkippedCount != 1 {
		t.Fatalf("skipped %+v", pv.Skipped)
	}
	wantCols := []columnInfo{{Name: "name"}, {Name: "url"}, {Name: "username"}, {Name: "password"}, {Name: "note"}}
	if !reflect.DeepEqual(pv.Columns, wantCols) {
		t.Fatalf("columns %+v", pv.Columns)
	}

	got := items(t, tv.s, res.FolderID)
	if len(got) != 5 {
		t.Fatalf("items %v", len(got))
	}
	mail := got["Mock Mail"]
	want := []fieldView{
		{vault.FieldEmail, "Email", "mock.user@example.com"},
		{vault.FieldURL, "Website", "https://mail.example.com/login"},
		{vault.FieldPassword, "Password", "Mock-Pass-Alpha-111"},
		{vault.FieldNote, "Note", "mock note alpha"},
	}
	if !reflect.DeepEqual(fieldList(mail), want) {
		t.Fatalf("Mock Mail fields %+v", fieldList(mail))
	}
	if got["Mock Mail#2"] == nil {
		t.Fatal("duplicate row was not imported as it is")
	}
	// No name → registrable domain of the first URL.
	shop := got["example.org"]
	if shop == nil || shop.Fields[0].Kind != vault.FieldUsername {
		t.Fatalf("shop item %+v", got)
	}
	// Any scheme://host is a Website, kept as given.
	app := got["Mock App"]
	if app.Fields[1].Kind != vault.FieldURL || app.Fields[1].Value != "android://mockhash@com.example.mockapp/" {
		t.Fatalf("android url %+v", app.Fields[1])
	}
	q := got["Mock, Quoted"]
	if q.Fields[2].Value != `Mock-Pass-"Delta"-444` || q.Fields[3].Value != "line one mock\nline two mock" {
		t.Fatalf("quoted %+v", fieldList(q))
	}
	if !q.Fields[2].IsHidden() {
		t.Fatal("password not hidden")
	}

	// A second import the same day gets " (2)"; nothing existing changes.
	before := recordCount(t, tv.s)
	_, res2 := mustImport(t, tv.s, req(fixturePath(t, "chrome.csv"), FormatChrome, ""))
	if res2.FolderName != "Imported from Chrome · 2026-12-12 (2)" {
		t.Fatalf("second folder %q", res2.FolderName)
	}
	if recordCount(t, tv.s) != before+1+5 {
		t.Fatalf("records %d → %d", before, recordCount(t, tv.s))
	}
	if len(items(t, tv.s, res.FolderID)) != 5 {
		t.Fatal("first import folder changed")
	}
}

func TestFirefoxImport(t *testing.T) {
	tv := newVault(t)
	_, res := mustImport(t, tv.s, req(fixturePath(t, "firefox.csv"), FormatFirefox, ""))
	got := items(t, tv.s, res.FolderID)
	forum, uk := got["example.com"], got["example.co.uk"]
	if forum == nil || uk == nil {
		t.Fatalf("names %v", got)
	}
	if forum.CreatedAt != "2023-11-14T22:13:20Z" {
		t.Fatalf("createdAt %q", forum.CreatedAt)
	}
	if uk.Fields[0].Kind != vault.FieldEmail || len(uk.Fields) != 3 {
		t.Fatalf("uk fields %+v", fieldList(uk))
	}
}

func TestAppleImport(t *testing.T) {
	tv := newVault(t)
	pv, res := mustImport(t, tv.s, req(fixturePath(t, "apple.csv"), FormatApple, ""))
	if !reflect.DeepEqual(pv.Warnings, []RowReason{{Row: 3, Reason: warnTOTPUnreadable}}) || pv.WarningCount != 1 {
		t.Fatalf("warnings %+v", pv.Warnings)
	}
	got := items(t, tv.s, res.FolderID)
	bank := got["Mock Bank (mock-bank-user)"]
	if bank.Fields[3].Kind != vault.FieldTOTP || bank.Fields[3].TOTP.Issuer != "MockBank" {
		t.Fatalf("bank fields %+v", fieldList(bank))
	}
	broken := got["Mock Broken 2FA"]
	last := broken.Fields[len(broken.Fields)-1]
	if last.Kind != vault.FieldText || last.Label != labelTOTPBad || !last.IsHidden() ||
		last.Value != "mock-not-a-totp-secret!!" {
		t.Fatalf("broken 2FA kept as %+v", last)
	}
	plain := got["Mock Plain Key"]
	if plain.Fields[1].Kind != vault.FieldText || plain.Fields[1].Label != "Website" {
		t.Fatalf("non-URL website %+v", fieldList(plain))
	}
	if plain.Fields[3].Kind != vault.FieldTOTP {
		t.Fatalf("base32 key %+v", fieldList(plain))
	}
}

func TestGenericImport(t *testing.T) {
	tv := newVault(t)
	path := fixturePath(t, "generic.csv")
	pv := mustPreview(t, tv.s, req(path, FormatGeneric, ""))
	want := []columnInfo{
		{"Title", colName, false}, {"Login", colUsername, false}, {"Password", colPassword, false},
		{"Website", colURL, false}, {"Email", colEmail, false}, {"PIN", colText, true},
		{"Security answer", colText, true}, {"Account no", colText, false}, {"Comments", colNote, false},
	}
	if !reflect.DeepEqual(pv.Columns, want) {
		t.Fatalf("suggested columns %+v", pv.Columns)
	}
	if pv.FolderName != "Imported from CSV file · 2026-12-12" {
		t.Fatalf("folder %q", pv.FolderName)
	}

	// The user's mapping: show the PIN, skip the account number, Login as Email.
	r := req(path, FormatGeneric, "")
	r.Options.Columns = []ColumnMap{{colName, false}, {colEmail, false}, {colPassword, false}, {colURL, false},
		{colEmail, false}, {colText, false}, {colText, true}, {colSkip, false}, {colNote, false}}
	pv2 := mustPreview(t, tv.s, r)
	if pv2.Columns[5].Hide || pv2.Columns[7].Kind != colSkip {
		t.Fatalf("mapping not used %+v", pv2.Columns)
	}
	res, err := RunCommit(tv.s, r, pv2.FileSHA256)
	if err != nil {
		t.Fatal(err)
	}
	club := items(t, tv.s, res.FolderID)["Mock Club"]
	wantF := []fieldView{
		{vault.FieldEmail, "Email", "club-mock"}, // the user's choice wins over the email rule
		{vault.FieldEmail, "Email", "club@example.com"},
		{vault.FieldURL, "Website", "club.example.com"},
		{vault.FieldPassword, "Password", "Mock-Pass-Juliet-1010"},
		{vault.FieldText, "PIN", "4321"},
		{vault.FieldText, "Security answer", "mock-answer-kilo"},
		{vault.FieldNote, "Note", "mock club comment"},
	}
	if !reflect.DeepEqual(fieldList(club), wantF) {
		t.Fatalf("fields %+v", fieldList(club))
	}
	if club.Fields[4].IsHidden() || !club.Fields[5].IsHidden() {
		t.Fatal("hide flags not applied")
	}

	// Wrong mapping length / unknown kind → invalid options; a mapping for another format too.
	r.Options.Columns = r.Options.Columns[:3]
	_, err = RunPreview(tv.s, r)
	wantErr(t, err, ErrBadOptions)
	r.Options.Columns = []ColumnMap{{"secret", false}, {}, {}, {}, {}, {}, {}, {}, {}}
	_, err = RunPreview(tv.s, r)
	wantErr(t, err, ErrBadOptions)
}

func TestSecretHeaderWords(t *testing.T) {
	for h, want := range map[string]bool{"PIN": true, "Recovery codes": true, "API Token": true, "cvv": true,
		"Passphrase": true, "Secret": true, "License key": true, "Answer 1": true, "Account no": false, "Phone": false} {
		if _, hide := suggestColumn(h); hide != want {
			t.Errorf("%q hide = %v", h, hide)
		}
	}
	if k, hide := suggestColumn("Password"); k != colPassword || hide {
		t.Error("known header must win")
	}
}

func TestParseOptions(t *testing.T) {
	for _, bad := range []string{`{"date":"12/12/2026"}`, `{"x":1}`, `{"date":"2026-12-12","date":"2026-12-13"}`, `[`,
		`{"columns":[{"kind":"name","hide":false}]}`} {
		if _, err := ParseOptions([]byte(bad), FormatChrome); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	o, err := ParseOptions([]byte(`{"date":"2026-12-12","columns":[{"kind":"name","hide":true}]}`), FormatGeneric)
	if err != nil || o.Date != testDate || len(o.Columns) != 1 {
		t.Fatal(o, err)
	}
	if o, err := ParseOptions(nil, FormatChrome); err != nil || o.Date != "" {
		t.Fatal(err)
	}
}

func TestWrongFormat(t *testing.T) {
	tv := newVault(t)
	cases := []struct {
		file string
		f    Format
	}{
		{"chrome.csv", FormatFirefox}, {"chrome.csv", FormatApple}, {"firefox.csv", FormatChrome},
		{"apple.csv", FormatChrome}, {"generic.csv", FormatApple}, {"bitwarden.json", FormatChrome},
		{"chrome.csv", FormatBitwarden},
	}
	for _, c := range cases {
		_, err := RunPreview(tv.s, req(fixturePath(t, c.file), c.f, ""))
		wantCode(t, err, CodeFormat)
	}
	_, err := RunPreview(tv.s, req(writeTemp(t, "x.csv", []byte("name,url\n\xff\xfe,x\n")), FormatGeneric, ""))
	wantErr(t, err, ErrNotUTF8)
	_, err = RunPreview(tv.s, req(writeTemp(t, "x.csv", []byte("a,b\n\"x\"y,z\n")), FormatGeneric, ""))
	wantCode(t, err, CodeFormat)
	_, err = RunPreview(tv.s, req(writeTemp(t, "x.csv", nil), FormatGeneric, ""))
	wantCode(t, err, CodeFormat)
}

func TestExtraColumnsRowSkipped(t *testing.T) {
	tv := newVault(t)
	p := writeTemp(t, "c.csv", []byte("name,url,username,password\nMock,https://a.example.com,u-mock,pw-mock-1,extra-mock\n"))
	pv := mustPreview(t, tv.s, req(p, FormatChrome, ""))
	if pv.Counts.Items != 0 || !reflect.DeepEqual(pv.Skipped, []RowReason{{2, skipColumns}}) {
		t.Fatalf("%+v", pv)
	}
}

func TestBOMAndShortRows(t *testing.T) {
	tv := newVault(t)
	p := writeTemp(t, "c.csv", append(append([]byte{}, utf8BOM...), []byte("name,url,username,password,note\nMock,https://a.example.com,u-mock\n")...))
	pv := mustPreview(t, tv.s, req(p, FormatChrome, ""))
	if pv.Counts.Items != 1 {
		t.Fatalf("%+v", pv)
	}
}

func TestLooksLikeEmailAndURL(t *testing.T) {
	for v, want := range map[string]bool{"a@b.co": true, "a@b": false, "a@@b.co": false, "@b.co": false,
		"user name@b.co": false, "plain": false} {
		if looksLikeEmail(v) != want {
			t.Errorf("email %q", v)
		}
	}
	for v, want := range map[string]bool{"https://x.example.com/a": true, "example.com": true,
		"android://h@com.app/": true, "not a url": false, "localhost": false, "http://": false} {
		if looksLikeURL(v) != want {
			t.Errorf("url %q", v)
		}
	}
}

func TestSharedFormatApps(t *testing.T) {
	for id, name := range map[string]string{
		"": "Chrome", "brave": "Brave", "edge": "Edge", "google": "Google Password Manager",
	} {
		o, err := ParseOptions([]byte(`{"date":"2026-12-12","app":"`+id+`"}`), FormatChrome)
		if err != nil {
			t.Fatalf("%q: %v", id, err)
		}
		got, err := rootFolderName(appName(&parsed{}, FormatChrome, o), o.Date, &vault.Tree{})
		if want := "Imported from " + name + " · 2026-12-12"; err != nil || got != want {
			t.Errorf("%q: %q, %v", id, got, err)
		}
	}
	for _, f := range []Format{FormatFirefox, FormatApple, FormatBitwarden, FormatGeneric} {
		if _, err := ParseOptions([]byte(`{"app":"brave"}`), f); err == nil {
			t.Errorf("%s accepted another app", f)
		}
	}
	if _, err := ParseOptions([]byte(`{"app":"other"}`), FormatChrome); err == nil {
		t.Error("accepted an unknown app")
	}
}
