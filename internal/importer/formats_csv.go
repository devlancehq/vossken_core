package importer

import (
	"strconv"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// Required columns per format.
var csvRequired = map[Format][]string{
	FormatChrome:  {"name", "url", "username", "password"},                                  // + note in newer versions
	FormatFirefox: {"url", "username", "password", "httprealm", "formactionorigin", "guid"}, // + timecreated, timelastused, timepasswordchanged
	FormatApple:   {"title", "url", "username", "password"},                                 // + notes, otpauth
}

// parseCSV parses one of the CSV formats into drafts.
func parseCSV(data []byte, f Format, opts Options) (*parsed, error) {
	t, err := readCSV(data, f)
	if err != nil {
		return nil, err
	}
	p := &parsed{}
	for _, h := range t.header {
		p.columns = append(p.columns, columnInfo{Name: h})
	}
	if f == FormatGeneric {
		return p, parseGeneric(t, p, opts)
	}
	idx := headerIndex(t.header)
	for _, req := range csvRequired[f] {
		if _, ok := idx[req]; !ok {
			return nil, formatErr(f)
		}
	}
	col := func(name string) int {
		if i, ok := idx[name]; ok {
			return i
		}
		return -1
	}
	for i, rec := range t.rows {
		row := t.rowNum[i]
		if len(rec) > len(t.header) {
			p.skip(row, skipColumns)
			continue
		}
		d := &draft{row: row, cat: catLogin}
		switch f {
		case FormatChrome:
			d.name = cell(rec, col("name"))
			d.addIdent("", cell(rec, col("username")))
			d.addURL(cell(rec, col("url")))
			d.addPassword(cell(rec, col("password")))
			d.addNote(cell(rec, col("note")))
		case FormatFirefox:
			// Ignored on purpose: timeLastUsed, guid, httpRealm, formActionOrigin, timePasswordChanged.
			d.addIdent("", cell(rec, col("username")))
			d.addURL(cell(rec, col("url")))
			d.addPassword(cell(rec, col("password")))
			d.created = unixMillis(cell(rec, col("timecreated")))
		case FormatApple:
			d.name = cell(rec, col("title"))
			d.addIdent("", cell(rec, col("username")))
			d.addURL(cell(rec, col("url")))
			d.addPassword(cell(rec, col("password")))
			d.addTOTP(cell(rec, col("otpauth")))
			d.addNote(cell(rec, col("notes")))
		}
		p.add(d)
	}
	return p, nil
}

// unixMillis reads Firefox's timeCreated (ms since 1970); zero if missing or invalid.
func unixMillis(s string) time.Time {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 1<<53 {
		return time.Time{}
	}
	return time.UnixMilli(n)
}

// Generic CSV: the user maps each column to a kind.

// Column kinds.
const (
	colName     = "name"
	colURL      = "url"
	colUsername = "username"
	colEmail    = "email"
	colPassword = "password"
	colTOTP     = "totp"
	colNote     = "note"
	colText     = "text"
	colSkip     = "skip"
)

var columnKinds = map[string]bool{colName: true, colURL: true, colUsername: true, colEmail: true,
	colPassword: true, colTOTP: true, colNote: true, colText: true, colSkip: true}

// knownHeaders pre-fills the mapping for common header names. Anything else is Text.
var knownHeaders = map[string]string{
	"name": colName, "title": colName,
	"url": colURL, "website": colURL, "web site": colURL, "uri": colURL, "login_uri": colURL, "login uri": colURL,
	"username": colUsername, "user name": colUsername, "user": colUsername, "login": colUsername,
	"login_username": colUsername,
	"email":          colEmail, "e-mail": colEmail, "email address": colEmail,
	"password": colPassword, "login_password": colPassword,
	"totp": colTOTP, "otp": colTOTP, "otpauth": colTOTP, "2fa": colTOTP, "login_totp": colTOTP,
	"note": colNote, "notes": colNote, "comment": colNote, "comments": colNote,
}

// SecretHeaderWords: a Text column whose header contains one of these words
// starts hidden. The user can still change it.
var SecretHeaderWords = []string{"pass", "pin", "secret", "token", "key", "code", "cvv", "answer", "recovery"}

func headerLooksSecret(h string) bool {
	l := strings.ToLower(h)
	for _, w := range SecretHeaderWords {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// suggestColumn is the pre-filled mapping for one header.
func suggestColumn(h string) (kind string, hide bool) {
	if k, ok := knownHeaders[strings.ToLower(strings.TrimSpace(h))]; ok {
		return k, false
	}
	return colText, headerLooksSecret(h)
}

func columnLabel(h string, i int) string {
	if blank(h) {
		return "Column " + strconv.Itoa(i+1)
	}
	return strings.TrimSpace(h)
}

func parseGeneric(t *csvTable, p *parsed, opts Options) error {
	mapping := opts.Columns
	for i, h := range t.header {
		k, hide := suggestColumn(h)
		p.columns[i].Kind, p.columns[i].Hide = k, hide
	}
	if mapping == nil { // no mapping yet: use the suggestion
		for _, c := range p.columns {
			mapping = append(mapping, ColumnMap{Kind: c.Kind, Hide: c.Hide})
		}
	} else {
		if len(mapping) != len(t.header) {
			return ErrBadOptions
		}
		for i, m := range mapping {
			if !columnKinds[m.Kind] {
				return ErrBadOptions
			}
			p.columns[i].Kind, p.columns[i].Hide = m.Kind, m.Hide // report what was used
		}
	}
	for i, rec := range t.rows {
		row := t.rowNum[i]
		if len(rec) > len(t.header) {
			p.skip(row, skipColumns)
			continue
		}
		d := &draft{row: row, cat: catLogin}
		for c, m := range mapping {
			v := cell(rec, c)
			switch m.Kind {
			case colName:
				if blank(d.name) {
					d.name = v
				} else {
					d.addText(columnLabel(t.header[c], c), v, m.Hide) // a second name column is kept as text
				}
			case colURL:
				d.addURL(v)
			case colUsername:
				d.addIdent(vault.FieldUsername, v) // the user's choice wins over the email rule
			case colEmail:
				d.addIdent(vault.FieldEmail, v)
			case colPassword:
				d.addPassword(v)
			case colTOTP:
				d.addTOTP(v)
			case colNote:
				d.addNote(v)
			case colText:
				d.addText(columnLabel(t.header[c], c), v, m.Hide)
			}
		}
		p.add(d)
	}
	return nil
}
