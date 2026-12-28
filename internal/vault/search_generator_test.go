package vault

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestSearch(t *testing.T) {
	recs := []*Record{
		itemRec(rid(1), "GitLab Work", "", Field{Kind: FieldUsername, Label: "User", Value: "samuel"},
			Field{Kind: FieldPassword, Label: "Password", Value: "zebra-secret"}),
		itemRec(rid(2), "Bank", "", Field{Kind: FieldPassword, Label: "Card number", Value: "4111111111111111"},
			Field{Kind: FieldPIN, Label: "CVV", Value: "987"}, Field{Kind: FieldText, Label: "Name on card", Value: "Alex Kerr"}),
		itemRec(rid(3), "Crypto", "", Field{Kind: FieldWalletWords, Label: "BTC", Value: "abandon ability able"},
			Field{Kind: FieldKey, Label: "Backup", Key: &KeyValue{Value: "key-material", Encoding: "text", FileName: "wallet.pem"}}),
		itemRec(rid(4), "Café Notes", "", Field{Kind: FieldText, Label: "Hidden note", Value: "hidden-word", Hidden: true}),
		itemRec(rid(5), "Odd", "", Field{Kind: "hologram", Label: "unknownlabel", raw: []byte(`{"x":1}`)}),
		folderRec(rid(6), "Gitlab folder", ""),
	}
	tr := NewTree(recs)
	names := func(q string) string {
		var n []string
		for _, s := range tr.Search(q) {
			n = append(n, s.Name)
		}
		return strings.Join(n, ",")
	}
	tests := map[string]string{
		"gitlab":       "GitLab Work", // name, case-insensitive (folders not listed)
		"SAMUEL":       "GitLab Work", // visible value
		"git sam":      "GitLab Work", // all terms
		"git bank":     "",            // AND, not OR
		"zebra":        "",            // hidden value never
		"password":     "GitLab Work", // hidden field's label may match
		"4111":         "",            // card number never
		"987":          "",            // card code never
		"kerr":         "Bank",        // card holder is visible
		"wallet.pem":   "Crypto",      // a key's file name is visible
		"key-material": "",            // key never
		"abandon":      "",            // wallet words never
		"cafe\u0301":   "Café Notes",  // NFC
		"hidden-word":  "",            // hidden text value
		"crypt" + "o":  "Crypto",      // plain
		"\u212Aerr":    "Bank",        // Kelvin sign K matches the holder "Kerr" (like EqualFold)
		"ban\u212A":    "Bank",        // ... inside a word
		"\u017Fearch":  "",            // long s folds to s (no item "search"; must not panic)
		"unknownlabel": "",            // unknown fields not even by label
		"":             "",
		"   ":          "",
	}
	for q, want := range tests {
		if got := names(q); got != want {
			t.Errorf("Search(%q) = %q, want %q", q, got, want)
		}
	}
}

func TestSearchMatch(t *testing.T) {
	long := strings.Repeat("filler ", 10) + "Server: fsn1-01 " + strings.Repeat("tail ", 20)
	tr := NewTree([]*Record{
		itemRec(rid(1), "Hetzner", "",
			Field{Kind: FieldUsername, Label: "User", Value: "ops@example.com"},
			Field{Kind: FieldNote, Label: "Notes", Value: "Read token.\n\n\tServer:  fsn1-01"},
			Field{Kind: FieldPassword, Label: "Root password", Value: "zebra-secret"},
			Field{Kind: FieldText, Label: "Flagged", Value: "hidden-word", Hidden: true},
			Field{Kind: FieldKey, Label: "Deploy key", Key: &KeyValue{Value: "key-material", Encoding: "text", FileName: "id_fsn.pem"}},
			Field{Kind: FieldTOTP, Label: "Code", TOTP: &TOTPValue{Secret: "JBSWY3DPEHPK3PXP", Issuer: "Example", Account: "sam"}},
			Field{Kind: FieldNote, Label: "Long", Value: long + "e\u0301t\u00e9"},
			Field{Kind: FieldURL, Label: "Console", Value: "https://console.example.com/projects/quokka"}),
	})
	tests := []struct {
		query string
		want  *FieldMatch
	}{
		{"hetzner", nil},
		{"HETZ ner", nil},
		{"token", &FieldMatch{Label: "Notes", Excerpt: "Read token. Server: fsn1-01"}},
		// The name has one word, the field the other.
		{"hetzner ops", &FieldMatch{Label: "User", Excerpt: "ops@example.com"}},
		// The field with most of the words wins.
		{"sam example code", &FieldMatch{Label: "Code", Excerpt: "sam", Hidden: true}},
		{"root", &FieldMatch{Label: "Root password", Hidden: true}},
		{"flagged", &FieldMatch{Label: "Flagged", Hidden: true}},
		{"deploy", &FieldMatch{Label: "Deploy key", Hidden: true}},
		{"id_fsn", &FieldMatch{Label: "Deploy key", Excerpt: "id_fsn.pem", Hidden: true}},
		{"quokka", &FieldMatch{Label: "Console", Excerpt: "…le.com/projects/quokka"}},
		{"\u00e9t\u00e9", &FieldMatch{Label: "Long", Excerpt: "…tail tail tail \u00e9t\u00e9"}},
	}
	for _, tt := range tests {
		got := tr.Search(tt.query)
		if len(got) != 1 {
			t.Errorf("Search(%q): %d results", tt.query, len(got))
			continue
		}
		if !reflect.DeepEqual(got[0].Match, tt.want) {
			t.Errorf("Search(%q) matched %+v, want %+v", tt.query, got[0].Match, tt.want)
		}
	}

	m := tr.Search("filler")[0].Match
	if !strings.HasPrefix(m.Excerpt, "filler ") || !strings.HasSuffix(m.Excerpt, "…") ||
		utf8.RuneCountInString(m.Excerpt) > excerptLength+1 {
		t.Errorf("long value: %q", m.Excerpt)
	}
	for _, q := range []string{"zebra", "hidden-word", "key-material", "jbswy3dpehpk3pxp"} {
		if got := tr.Search(q); len(got) != 0 {
			t.Errorf("Search(%q) found a hidden value", q)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	for _, bad := range []PasswordOptions{{Length: 7, Lower: true}, {Length: 65, Lower: true}, {Length: 20}} {
		if _, err := GeneratePassword(bad); !errors.Is(err, ErrBadPasswordOptions) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	all := PasswordOptions{Length: 8, Lower: true, Upper: true, Digits: true, Symbols: true}
	for range 500 {
		pw, err := GeneratePassword(all)
		if err != nil || len(pw) != 8 {
			t.Fatal(err)
		}
		for _, c := range []string{lowerChars, upperChars, digitChars, symbolChars} {
			if !strings.ContainsAny(string(pw), c) {
				t.Fatalf("%s lacks a class", pw)
			}
		}
		if strings.ContainsAny(string(pw), " \"'\\`") {
			t.Fatalf("unwanted character in %s", pw)
		}
	}
	digits, _ := GeneratePassword(PasswordOptions{Length: 64, Digits: true})
	if strings.Trim(string(digits), digitChars) != "" {
		t.Fatalf("digits only: %s", digits)
	}
}

// foldText agrees with strings.EqualFold (the folder-name rule) on every
// pair of single runes in the BMP that EqualFold calls equal.
func TestFoldTextMatchesEqualFold(t *testing.T) {
	for r := rune(0); r < 0x10000; r++ {
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if foldText(string(r)) != foldText(string(f)) {
				t.Fatalf("%U and %U are EqualFold but fold differently", r, f)
			}
		}
	}
	if foldText("Stra\u00DFe") == foldText("STRASSE") {
		t.Fatal("simple folding only: ß and SS stay different (like folder names)")
	}
}
