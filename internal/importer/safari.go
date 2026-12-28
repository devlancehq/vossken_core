package importer

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/internal/vault"
)

// Safari exports a ZIP with a passwords CSV (Apple Passwords' columns) and a
// JSON file each for cards, history, bookmarks and extensions. File names
// depend on the language, so the content decides. Only passwords and cards are
// read, in memory. macOS may unpack the ZIP by itself, so the CSV alone works too.

const (
	maxZIPFiles   = 1_000
	safariPeek    = 4 << 10
	safariCardKey = `"payment_cards"`
)

var zipMagic = []byte("PK\x03\x04")

type safariCards struct {
	Cards []struct {
		Number json.RawMessage `json:"card_number"`
		Name   string          `json:"card_name"`
		Holder string          `json:"cardholder_name"`
		Month  json.RawMessage `json:"card_expiration_month"`
		Year   json.RawMessage `json:"card_expiration_year"`
	} `json:"payment_cards"`
}

func parseSafari(data []byte) (*parsed, error) {
	if !bytes.HasPrefix(data, zipMagic) {
		p, err := parseCSV(data, FormatApple, Options{})
		return p, asSafari(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, formatErr(FormatSafari)
	}
	if len(zr.File) > maxZIPFiles {
		return nil, ErrTooManyEntries
	}
	p := &parsed{}
	found, left := false, maxFileBytes
	for _, f := range zr.File {
		// Copies of macOS file details, not exported data.
		if strings.HasPrefix(f.Name, "__MACOSX/") {
			continue
		}
		ext := strings.ToLower(path.Ext(f.Name))
		if ext != ".csv" && ext != ".json" {
			continue
		}
		b, err := readZIPFile(f, ext == ".json", left)
		if err != nil {
			return nil, err
		}
		if b == nil {
			continue
		}
		left -= int64(len(b))
		if ext == ".csv" {
			err = p.addSafariPasswords(b)
		} else {
			err = p.addSafariCards(b)
		}
		crypto.Wipe(b)
		if err != nil {
			return nil, err
		}
		found = true
		if len(p.drafts) > maxEntries {
			return nil, ErrTooManyEntries
		}
	}
	if !found {
		return nil, formatErr(FormatSafari)
	}
	return p, nil
}

// readZIPFile unpacks one file, at most limit bytes. With cardsOnly it returns
// nil for a file that doesn't start like the cards, after a few KiB.
func readZIPFile(f *zip.File, cardsOnly bool, limit int64) ([]byte, error) {
	r, err := f.Open()
	if err != nil {
		return nil, formatErr(FormatSafari)
	}
	defer func() { _ = r.Close() }() // read-only
	var buf bytes.Buffer
	defer func() { crypto.Wipe(buf.Bytes()) }()
	if cardsOnly {
		if _, err := io.CopyN(&buf, r, safariPeek); err != nil && err != io.EOF { //nolint:errorlint // CopyN returns io.EOF unwrapped
			return nil, formatErr(FormatSafari)
		}
		if !bytes.Contains(buf.Bytes(), []byte(safariCardKey)) {
			return nil, nil
		}
	}
	if _, err := io.Copy(&buf, io.LimitReader(r, limit+1-int64(buf.Len()))); err != nil {
		return nil, formatErr(FormatSafari)
	}
	if int64(buf.Len()) > limit {
		return nil, ErrFileTooLarge
	}
	return bytes.Clone(buf.Bytes()), nil
}

func (p *parsed) addSafariPasswords(b []byte) error {
	in, err := parseCSV(b, FormatApple, Options{})
	if err != nil {
		return asSafari(err)
	}
	p.drafts = append(p.drafts, in.drafts...)
	p.skipped = append(p.skipped, in.skipped...)
	p.columns = in.columns
	return nil
}

func (p *parsed) addSafariCards(b []byte) error {
	var c safariCards
	if checkJSON(b) != nil || json.Unmarshal(b, &c) != nil {
		return formatErr(FormatSafari)
	}
	for i, card := range c.Cards {
		d := &draft{row: i + 1, cat: catCard, name: card.Name}
		d.addOther(vault.FieldPassword, labelCardNumber, jsonText(card.Number))
		d.addText(labelCardExpiry, cardExpiry(jsonText(card.Month), jsonText(card.Year)), false)
		d.addText(labelCardHolder, card.Holder, false)
		p.add(d)
	}
	return nil
}

// jsonText reads a string or a number.
func jsonText(b json.RawMessage) string {
	var s string
	if json.Unmarshal(b, &s) == nil {
		return s
	}
	var n json.Number
	if json.Unmarshal(b, &n) == nil {
		return n.String()
	}
	return ""
}

// asSafari names Safari in a format error of the CSV reader.
func asSafari(err error) error {
	if err != nil && vault.CodeOf(err) == CodeFormat && err != error(ErrNotUTF8) { //nolint:errorlint // same value
		return formatErr(FormatSafari)
	}
	return err
}
