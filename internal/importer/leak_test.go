package importer

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

// fixtureValues: every value in the fixtures (CSV cells below the header,
// JSON string values), 6+ characters so short words like "true" that JSON
// itself uses don't give false alarms.
func fixtureValues(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, name := range []string{"chrome.csv", "firefox.csv", "apple.csv", "generic.csv"} {
		r := csv.NewReader(bytes.NewReader(readFixture(t, name)))
		r.FieldsPerRecord = -1
		recs, err := r.ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range recs[1:] {
			out = append(out, rec...)
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	var doc any
	if err := json.Unmarshal(readFixture(t, "bitwarden.json"), &doc); err != nil {
		t.Fatal(err)
	}
	walk(doc)
	// Header names are returned on purpose (columns); a JSON value that
	// equals one ("Username" as a Bitwarden field name) isn't a leak.
	headers := map[string]bool{}
	for _, name := range []string{"chrome.csv", "firefox.csv", "apple.csv", "generic.csv"} {
		r := csv.NewReader(bytes.NewReader(readFixture(t, name)))
		h, _ := r.Read()
		for _, c := range h {
			headers[c] = true
		}
	}
	var long []string
	for _, v := range out {
		if headers[v] {
			continue
		}
		for _, line := range strings.Split(v, "\n") {
			if len(strings.TrimSpace(line)) >= 6 {
				long = append(long, strings.TrimSpace(line))
			}
		}
	}
	return long
}

// R1 / R7: no value from a file appears in any error text or in any preview /
// result the caller gets.
func TestNoValuesInErrorsOrResults(t *testing.T) {
	tv := newVault(t)
	var texts []string
	record := func(v any, err error) {
		if err != nil {
			texts = append(texts, err.Error())
			return
		}
		texts = append(texts, string(toJSON(t, v)))
	}
	formats := []Format{FormatChrome, FormatFirefox, FormatApple, FormatBitwarden, FormatGeneric, FormatSafari}
	files := []string{"chrome.csv", "firefox.csv", "apple.csv", "bitwarden.json", "generic.csv"}
	for _, file := range files {
		for _, f := range formats { // every file against every format: successes and format errors
			r := req(fixturePath(t, file), f, "")
			pv, err := RunPreview(tv.s, r)
			record(pv, err)
			if err == nil {
				record(RunCommit(tv.s, r, pv.FileSHA256))
			}
		}
	}
	// Protected file: wrong password, right password.
	path := protectedFile(t, protect(t, readFixture(t, "bitwarden.json"), "Mock-File-Password-Zulu", fastPBKDF2))
	record(RunPreview(tv.s, req(path, FormatBitwarden, "wrong")))
	record(RunPreview(tv.s, req(path, FormatBitwarden, "Mock-File-Password-Zulu")))
	// Broken files built from fixture values.
	for _, data := range []string{
		"name,url\n\"Mock-Pass-Alpha-111\"x,y\n",
		"name,url,username,password\n" + strings.Repeat("Mock-Pass-Bravo-222", 60000) + "\n",
		`{"encrypted":false,"items":[{"type":"Mock-Pass-Oscar-1212"}]}`,
		`{"encrypted":false,"items":[],"Mock-Pass-Oscar-1212":1,"Mock-Pass-Oscar-1212":2}`,
	} {
		for _, f := range formats {
			record(RunPreview(tv.s, req(writeTemp(t, "b", []byte(data)), f, "")))
		}
	}
	values := append(fixtureValues(t), "Mock-File-Password-Zulu", "Mock-Pass-Bravo-222", "Mock-Pass-Oscar-1212")
	if len(texts) < 30 {
		t.Fatalf("only %d texts checked", len(texts))
	}
	for _, text := range texts {
		for _, v := range values {
			if strings.Contains(text, v) {
				t.Errorf("value %q found in %q", v, text)
			}
		}
	}
}
