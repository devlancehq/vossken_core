package importer

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

const (
	safariCSV     = "Title,URL,Username,Password,Notes,OTPAuth\nMock Shop,https://shop.example.com/,mock-user,Mock-Pass-S-1,,\n"
	safariCardsJS = `{"metadata":{"browser_name":"Safari","data_type":"payment_cards"},"payment_cards":[
		{"card_number":"4111111111111111","card_name":"Mock Card","cardholder_name":"Mock Name","card_expiration_month":4,"card_expiration_year":2028}]}`
	safariHistory = `{"metadata":{"browser_name":"Safari","data_type":"history"},"history":[{"url":"https://visited.example.com"}]}`
)

func zipOf(t testing.TB, files ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		f, err := w.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(files[i+1])); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestSafariZIP(t *testing.T) {
	tv := newVault(t)
	path := writeTemp(t, "Safari.zip", zipOf(t, "Verlauf.json", safariHistory, "Lesezeichen.html", "<html>",
		"__MACOSX/._Passwörter.csv", "junk", "Passwörter.csv", safariCSV, "Zahlungskarten.json", safariCardsJS))
	pv, res := mustImport(t, tv.s, req(path, FormatSafari, ""))
	if want := (Counts{Items: 2, Logins: 1, Cards: 1}); pv.Counts != want {
		t.Fatalf("counts %+v", pv.Counts)
	}
	if res.FolderName != "Imported from Safari · "+testDate {
		t.Errorf("folder %q", res.FolderName)
	}
	got := items(t, tv.s, res.FolderID)
	if got["Mock Shop"] == nil || got["Mock Card"] == nil {
		t.Fatalf("items %v", got)
	}
	for _, f := range got["Mock Card"].Fields {
		if f.Label == labelCardExpiry && f.Value != "04/28" {
			t.Errorf("expiry %q", f.Value)
		}
	}
}

func TestSafariUnpackedCSV(t *testing.T) {
	tv := newVault(t)
	pv := mustPreview(t, tv.s, req(writeTemp(t, "Passwords.csv", []byte(safariCSV)), FormatSafari, ""))
	if pv.Counts.Logins != 1 {
		t.Fatalf("%+v", pv.Counts)
	}
}

func TestSafariRefused(t *testing.T) {
	tv := newVault(t)
	for name, data := range map[string][]byte{
		"no passwords":  zipOf(t, "History.json", safariHistory),
		"another CSV":   zipOf(t, "a.csv", "a,b\n1,2\n"),
		"broken ZIP":    []byte("PK\x03\x04 nothing"),
		"broken cards":  zipOf(t, "c.json", `{"payment_cards":[`),
		"not an export": []byte("hello,world\n1,2\n"),
	} {
		_, err := RunPreview(tv.s, req(writeTemp(t, "x", data), FormatSafari, ""))
		if vault.CodeOf(err) != CodeFormat || !strings.Contains(err.Error(), "Safari") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSafariLimits(t *testing.T) {
	old := maxFileBytes
	defer func() { maxFileBytes = old }()
	// Small as a ZIP, large when unpacked.
	bomb := zipOf(t, "Passwords.csv", safariCSV+strings.Repeat("\n", 1<<20))
	maxFileBytes = 1 << 18
	if int64(len(bomb)) > maxFileBytes {
		t.Fatal("the ZIP is too large for this test")
	}
	_, err := parseSafari(bomb)
	wantErr(t, err, ErrFileTooLarge)
	// The limit is for all files together.
	half := safariCSV + strings.Repeat("\n", 1<<17)
	_, err = parseSafari(zipOf(t, "a.csv", half, "b.csv", half))
	wantErr(t, err, ErrFileTooLarge)
	many := make([]string, 0, 2*(maxZIPFiles+1))
	for range maxZIPFiles + 1 {
		many = append(many, "a.txt", "")
	}
	_, err = parseSafari(zipOf(t, many...))
	wantErr(t, err, ErrTooManyEntries)
}
