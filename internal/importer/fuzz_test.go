package importer

import (
	"encoding/base64"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// Fuzz targets: every parser must refuse or accept without panicking, and a
// parsed file must plan without panicking (make fuzz runs them briefly).

func fuzzParse(t *testing.T, data []byte, f Format, opts Options) {
	p, err := parseFile(data, f, opts, nil)
	if err != nil || p.needsPassword {
		return
	}
	if _, err := buildPlan(p, f, opts, vault.NewTree(nil)); err != nil && vault.CodeOf(err) == vault.CodeInternal {
		t.Fatalf("internal error: %v", err)
	}
}

func addCSVSeeds(f *testing.F) {
	for _, name := range []string{"chrome.csv", "firefox.csv", "apple.csv", "generic.csv"} {
		b, err := readTestdata(name)
		if err == nil {
			f.Add(b)
		}
	}
	f.Add([]byte("a,b\n\"x\"\"y\",z\n"))
}

func FuzzChromeCSV(f *testing.F) {
	addCSVSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzParse(t, b, FormatChrome, Options{}) })
}

func FuzzFirefoxCSV(f *testing.F) {
	addCSVSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzParse(t, b, FormatFirefox, Options{}) })
}

func FuzzAppleCSV(f *testing.F) {
	addCSVSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) { fuzzParse(t, b, FormatApple, Options{}) })
}

func FuzzGenericCSV(f *testing.F) {
	addCSVSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		hide := len(b)%2 == 0
		fuzzParse(t, b, FormatGeneric, Options{})
		// With a mapping that fits the header, if there is one.
		if tab, err := readCSV(b, FormatGeneric); err == nil {
			cols := make([]ColumnMap, len(tab.header))
			kinds := []string{colName, colURL, colUsername, colEmail, colPassword, colTOTP, colNote, colText, colSkip}
			for i := range cols {
				cols[i] = ColumnMap{Kind: kinds[i%len(kinds)], Hide: hide}
			}
			fuzzParse(t, b, FormatGeneric, Options{Columns: cols})
		}
	})
}

func FuzzBitwardenJSON(f *testing.F) {
	if b, err := readTestdata("bitwarden.json"); err == nil {
		f.Add(b)
	}
	f.Add([]byte(`{"encrypted":true,"passwordProtected":true,"salt":"c2FsdA==","kdfType":0,"kdfIterations":1,` +
		`"encKeyValidation_DO_NOT_EDIT":"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",` +
		`"data":"2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		fuzzParse(t, b, FormatBitwarden, Options{})
		// With a password too, but never a slow KDF in a fuzz run.
		if fl, err := decodeBitwarden(b); err == nil && fl.KDFIterations != nil && *fl.KDFIterations <= 10 &&
			(fl.KDFMemory == nil || *fl.KDFMemory <= 8) {
			_, _ = parseBitwarden(b, []byte("pw"))
		}
	})
}

func FuzzReceivedJSON(f *testing.F) {
	f.Add([]byte(receivedJSON(`{"id":"a","scope":{"urls":["https://a.example"],"androidApps":[{"bundleId":"a.b","certificate":{"fingerprint":"AA"}}]},"credentials":[{"type":"basic-auth","username":{"value":"u"},"password":"p"},{"type":"totp","secret":"JBSWY3DP","period":30},`+
		passkeyJSON("AAAAAAAAAAAAAAAAAAAAAAAAAAA", "dXNlcg", base64.RawURLEncoding.EncodeToString(p256Key(f)))+`]}`,
		`{"title":"A","items":[{"item":"a"}],"subCollections":[{"title":"B","items":[{"item":"a"}]}]}`)))
	f.Fuzz(func(t *testing.T, b []byte) { fuzzParse(t, b, FormatReceived, Options{}) })
}

func FuzzSafariZIP(f *testing.F) {
	f.Add(zipOf(f, "Passwords.csv", safariCSV, "PaymentCards.json", safariCardsJS))
	f.Add([]byte(safariCSV))
	f.Fuzz(func(t *testing.T, b []byte) { fuzzParse(t, b, FormatSafari, Options{}) })
}

func FuzzCheckJSON(f *testing.F) {
	f.Add([]byte(`{"a":[1,{"b":null}],"c":"d"}`))
	f.Add([]byte(`[[[]]]`))
	f.Fuzz(func(t *testing.T, b []byte) { _ = checkJSON(b) })
}

func FuzzParseEncString(f *testing.F) {
	f.Add("2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	f.Fuzz(func(t *testing.T, s string) {
		e, err := parseEncString(s)
		if err != nil {
			return
		}
		key := make([]byte, 32)
		_, _ = e.open(key, key)
	})
}
