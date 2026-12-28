package importer

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// checkJSON walks the whole document before decoding: exactly one value, valid
// UTF-8, nesting at most maxJSONDepth, and no duplicate keys, not even after case
// folding (encoding/json matches field names case-insensitively, so
// "Password" and "password" would land in one field). Returns a *vault.Error for
// a limit, or an error for malformed JSON.
func checkJSON(b []byte) error {
	if !utf8.Valid(b) {
		return errNotJSON
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	type frame struct {
		object  bool
		keys    map[string]bool
		wantKey bool
	}
	var stack []*frame
	values := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errNotJSON
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.object && top.wantKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				continue
			}
			k, ok := tok.(string)
			if !ok {
				return errNotJSON
			}
			fk := strings.ToLower(k)
			if top.keys[fk] {
				return errDuplicateKey
			}
			top.keys[fk] = true
			top.wantKey = false
			continue
		}
		if len(stack) == 0 {
			values++
			if values > 1 {
				return errNotJSON
			}
		}
		if top != nil && top.object {
			top.wantKey = true // next comes another key or '}'
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{', '[':
				if len(stack) >= maxJSONDepth {
					return ErrJSONTooDeep
				}
				stack = append(stack, &frame{object: d == '{', keys: map[string]bool{}, wantKey: d == '{'})
			case ']':
				stack = stack[:len(stack)-1]
				if top != nil && len(stack) > 0 && stack[len(stack)-1].object {
					stack[len(stack)-1].wantKey = true
				}
			}
		}
	}
	if len(stack) != 0 || values != 1 {
		return errNotJSON
	}
	return nil
}

var (
	errNotJSON      = errors.New("importer: not well-formed JSON")
	errDuplicateKey = errors.New("importer: duplicate JSON key")
)
