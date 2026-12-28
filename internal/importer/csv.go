package importer

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

// csvTable is a parsed CSV file: the header and the data records with their
// spreadsheet row numbers (header = row 1).
type csvTable struct {
	header []string
	rows   [][]string
	rowNum []int
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// readCSV checks the limits and parses with encoding/csv. Records may differ in
// length (the format code decides), and a stray quote is an error.
func readCSV(data []byte, f Format) (*csvTable, error) {
	data = bytes.TrimPrefix(data, utf8BOM)
	if !utf8.Valid(data) {
		return nil, ErrNotUTF8
	}
	if err := checkLines(data); err != nil {
		return nil, err
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.LazyQuotes = false
	r.ReuseRecord = false
	t := &csvTable{}
	for n := 1; ; n++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				// Only the line number; never any text from the parser.
				return nil, newErr(CodeFormat, "This file isn't a valid CSV file (line "+strconv.Itoa(pe.StartLine)+")")
			}
			return nil, formatErr(f)
		}
		if len(rec) > maxColumns {
			return nil, ErrTooManyColumns
		}
		if n == 1 {
			t.header = rec
			continue
		}
		if len(t.rows) >= maxEntries {
			return nil, ErrTooManyEntries
		}
		t.rows = append(t.rows, rec)
		t.rowNum = append(t.rowNum, n)
	}
	if len(t.header) == 0 {
		return nil, formatErr(f)
	}
	return t, nil
}

// checkLines refuses a physical line longer than maxLineBytes, which bounds the
// reader's buffers.
func checkLines(data []byte) error {
	line := 1
	for len(data) > 0 {
		i := bytes.IndexByte(data, '\n')
		l := len(data)
		if i >= 0 {
			l = i
		}
		if l > maxLineBytes {
			return lineTooLong(line)
		}
		if i < 0 {
			break
		}
		data = data[i+1:]
		line++
	}
	return nil
}

// headerIndex maps lowercased, trimmed header names to their first column.
func headerIndex(h []string) map[string]int {
	m := make(map[string]int, len(h))
	for i, name := range h {
		k := strings.ToLower(strings.TrimSpace(name))
		if _, ok := m[k]; !ok {
			m[k] = i
		}
	}
	return m
}

// cell returns column i of rec, or "" when the record is shorter.
func cell(rec []string, i int) string {
	if i < 0 || i >= len(rec) {
		return ""
	}
	return rec[i]
}
