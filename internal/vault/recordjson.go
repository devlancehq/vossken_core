package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Record plaintext, schema 1:
//
//	item:   {"schema":1,"kind":"item","name":…,"folderId":<id>|null,"createdAt":<RFC3339 UTC>,
//	         ["conflictOf":<id>, "conflict":{"kept":{"device":<id>,"at":<RFC3339>},"other":{…}},]
//	         "fields":[{"id","kind","label","value","hidden"}, …]}
//	folder: {"schema":1,"kind":"folder","name":…,"parentId":<id>|null,"createdAt":<RFC3339 UTC>}
//	device: {"schema":1,"kind":"device","deviceId":<id>,"name":…,"platform":…}
//	tombstone: {"deleted":true}
//
// Anything this version can't fully represent is kept as its exact bytes and never
// re-encoded: an unknown record becomes RecordUnsupported (read-only), and an
// unknown field becomes a hidden, read-only field kept in its place.

// Item is a decoded item record.
type Item struct {
	Name       string
	FolderID   *string
	CreatedAt  string        // RFC 3339 UTC, set once
	ConflictOf string        // "" unless this is a conflict copy
	Conflict   *ConflictInfo // where both versions came from; nil when unknown
	Fields     []Field

	extra []member // unknown top-level keys, in order, exact bytes
}

// Folder is a decoded folder record.
type Folder struct {
	Name      string
	ParentID  *string
	CreatedAt string

	extra []member
}

var tombstonePlaintext = []byte(`{"deleted":true}`)

// errUnsupported means "authentic, but this version can't represent it".
// Callers turn it into RecordUnsupported.
var errUnsupported = errors.New("unsupported record plaintext")

// Decoding

// member is one key/value of a JSON object, as original bytes.
type member struct {
	key    string          // unescaped key
	rawKey []byte          // the key exactly as written, with quotes
	value  json.RawMessage // the value exactly as written
}

// parseObject splits b into its members in order. It fails unless b is exactly
// one JSON object without duplicate keys (parsers disagree on duplicates).
func parseObject(b []byte) (members []member, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	seen := map[string]bool{}
	for dec.More() {
		start := dec.InputOffset()
		tok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, isString := tok.(string)
		rawKey := bytes.TrimLeft(b[start:dec.InputOffset()], " \t\r\n,")
		if !isString || seen[key] || len(rawKey) < 2 || rawKey[0] != '"' || rawKey[len(rawKey)-1] != '"' {
			return nil, false
		}
		seen[key] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, false
		}
		members = append(members, member{key: key, rawKey: bytes.Clone(rawKey), value: v})
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false // trailing data
	}
	return members, true
}

func lookup(ms []member, key string) (json.RawMessage, bool) {
	for _, m := range ms {
		if m.key == key {
			return m.value, true
		}
	}
	return nil, false
}

// decodeString and decodeNullableString decode one value strictly. Invalid UTF-8 is
// refused instead of being replaced, so a value never changes silently.
func decodeString(v json.RawMessage) (string, error) {
	var s string
	if len(v) == 0 || v[0] != '"' || !utf8.Valid(v) || json.Unmarshal(v, &s) != nil {
		return "", errUnsupported
	}
	return s, nil
}

func decodeNullableString(v json.RawMessage) (*string, error) {
	if string(v) == "null" {
		return nil, nil
	}
	s, err := decodeString(v)
	return &s, err
}

func decodeBool(v json.RawMessage) (bool, error) {
	switch string(v) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errUnsupported
}

// decoded is the result of decoding a record plaintext of a known schema.
type decoded struct {
	kind   RecordKind
	item   *Item
	folder *Folder
	device *DeviceInfo
}

// schemaDecoders maps the exact "schema" value to its decoder. Each decoder
// returns the current in-memory model; an older schema is upgraded in memory and
// only written in the new schema when edited.
//
// To add schema 2: write decodeSchema2, turn decodeSchema1 into an upgrade, add a
// schema-2 fixture next to testdata/records_schema1.json. Never remove a released schema.
var schemaDecoders = map[string]func([]member) (decoded, error){
	"1": decodeSchema1,
}

// decodePlaintext picks the decoder by "schema". Anything it can't represent is errUnsupported.
func decodePlaintext(pt []byte) (decoded, error) {
	ms, ok := parseObject(pt)
	if !ok {
		return decoded{}, errUnsupported
	}
	schema, _ := lookup(ms, "schema")
	dec, ok := schemaDecoders[string(schema)]
	if !ok {
		return decoded{}, errUnsupported
	}
	return dec(ms)
}

func decodeSchema1(ms []member) (decoded, error) {
	kind, _ := lookup(ms, "kind")
	switch string(kind) {
	case `"item"`:
		it, err := decodeItem(ms)
		return decoded{kind: RecordItem, item: it}, err
	case `"folder"`:
		f, err := decodeFolder(ms)
		return decoded{kind: RecordFolder, folder: f}, err
	case `"device"`:
		d, err := decodeDevice(ms)
		return decoded{kind: RecordDevice, device: d}, err
	}
	return decoded{}, errUnsupported
}

var (
	itemKeys   = map[string]bool{"schema": true, "kind": true, "name": true, "folderId": true, "createdAt": true, "conflictOf": true, "fields": true}
	folderKeys = map[string]bool{"schema": true, "kind": true, "name": true, "parentId": true, "createdAt": true}
)

func decodeItem(ms []member) (*Item, error) {
	get := func(k string) json.RawMessage { v, _ := lookup(ms, k); return v }
	for _, k := range []string{"name", "folderId", "createdAt", "fields"} {
		if _, ok := lookup(ms, k); !ok {
			return nil, errUnsupported
		}
	}
	it := &Item{}
	var err error
	if it.Name, err = decodeString(get("name")); err != nil {
		return nil, err
	}
	if it.FolderID, err = decodeNullableString(get("folderId")); err != nil {
		return nil, err
	}
	if it.CreatedAt, err = decodeString(get("createdAt")); err != nil {
		return nil, err
	}
	if v, ok := lookup(ms, "conflictOf"); ok {
		if it.ConflictOf, err = decodeString(v); err != nil {
			return nil, err
		}
	}
	var fields []json.RawMessage
	if fv := get("fields"); len(fv) == 0 || fv[0] != '[' || json.Unmarshal(fv, &fields) != nil {
		return nil, errUnsupported
	}
	for _, raw := range fields {
		it.Fields = append(it.Fields, decodeField(raw))
	}
	it.extra = extraMembers(ms, itemKeys)
	if v, ok := lookup(it.extra, "conflict"); ok {
		if info, ok := decodeConflictInfo(v); ok {
			it.setConflict(it.ConflictOf, info)
		}
	}
	return it, nil
}

func decodeFolder(ms []member) (*Folder, error) {
	get := func(k string) json.RawMessage { v, _ := lookup(ms, k); return v }
	for _, k := range []string{"name", "parentId", "createdAt"} {
		if _, ok := lookup(ms, k); !ok {
			return nil, errUnsupported
		}
	}
	f := &Folder{}
	var err error
	if f.Name, err = decodeString(get("name")); err != nil {
		return nil, err
	}
	if f.ParentID, err = decodeNullableString(get("parentId")); err != nil {
		return nil, err
	}
	if f.CreatedAt, err = decodeString(get("createdAt")); err != nil {
		return nil, err
	}
	f.extra = extraMembers(ms, folderKeys)
	return f, nil
}

func extraMembers(ms []member, known map[string]bool) []member {
	var extra []member
	for _, m := range ms {
		if !known[m.key] {
			extra = append(extra, m)
		}
	}
	return extra
}

// Encoding. Written by hand because encoding/json would re-compact and
// HTML-escape RawMessage values, changing unknown fields' bytes.

func encodeItem(it *Item) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(`{"schema":1,"kind":"item","name":`)
	writeJSON(&b, it.Name)
	b.WriteString(`,"folderId":`)
	writeJSON(&b, it.FolderID)
	b.WriteString(`,"createdAt":`)
	writeJSON(&b, it.CreatedAt)
	if it.ConflictOf != "" {
		b.WriteString(`,"conflictOf":`)
		writeJSON(&b, it.ConflictOf)
	}
	if it.Conflict != nil {
		writeConflictInfo(&b, it.Conflict)
	}
	b.WriteString(`,"fields":[`)
	for i, f := range it.Fields {
		if i > 0 {
			b.WriteByte(',')
		}
		if f.raw != nil { // read-only field: exact original bytes
			b.Write(f.raw)
			continue
		}
		writeJSON(&b, f.toJSON())
	}
	b.WriteByte(']')
	writeExtra(&b, it.extra)
	b.WriteByte('}')
	return b.Bytes(), nil
}

// writeExtra appends kept unknown top-level keys after the known ones.
func writeExtra(b *bytes.Buffer, extra []member) {
	for _, m := range extra {
		b.WriteByte(',')
		b.Write(m.rawKey)
		b.WriteByte(':')
		b.Write(m.value)
	}
}

func encodeFolder(f *Folder) []byte {
	var b bytes.Buffer
	b.WriteString(`{"schema":1,"kind":"folder","name":`)
	writeJSON(&b, f.Name)
	b.WriteString(`,"parentId":`)
	writeJSON(&b, f.ParentID)
	b.WriteString(`,"createdAt":`)
	writeJSON(&b, f.CreatedAt)
	writeExtra(&b, f.extra)
	b.WriteByte('}')
	return b.Bytes()
}

// writeJSON appends v as compact JSON without HTML escaping. Inputs are already
// validated, so encoding can't fail.
func writeJSON(b *bytes.Buffer, v any) {
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic("vault: encoding validated record failed") // programming error
	}
	b.Truncate(b.Len() - 1) // Encode adds '\n'
}

func validText(s string) bool { return utf8.ValidString(s) }
