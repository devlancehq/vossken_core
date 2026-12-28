package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// Canonical JSON: encoding/json output of this package's structs (keys in struct
// field order, which this package keeps alphabetical), no whitespace, no HTML escaping, no trailing newline.
//
// Every message must be exactly the canonical encoding of its type. This single
// rule rejects unknown or duplicate keys, other key orders, whitespace, needless
// escapes, invalid UTF-8, numbers like 1.0, and trailing data.

// MaxDepth is the deepest nesting any message has; deeper input is refused before decoding.
const MaxDepth = 4

// ErrNotCanonical: the input isn't the canonical encoding of the expected type.
// The message never includes the input.
var ErrNotCanonical = errors.New("protocol: not canonical JSON")

// Marshal returns the canonical encoding of v. v must be one of this package's
// types, so encoding can't fail; a failure is a programming error.
func Marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic("protocol: encoding failed")
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// DecodeStrict decodes b into v and refuses anything but its exact canonical
// encoding. Callers limit len(b) first.
func DecodeStrict(b []byte, v any) error {
	if !depthOK(b, MaxDepth) {
		return ErrNotCanonical
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return ErrNotCanonical
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrNotCanonical
	}
	if !bytes.Equal(Marshal(v), b) {
		return ErrNotCanonical
	}
	return nil
}

// depthOK reports whether b nests no deeper than max (brackets inside strings don't count).
func depthOK(b []byte, max int) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range b {
		switch {
		case inString:
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			depth++
			if depth > max {
				return false
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return true
}
