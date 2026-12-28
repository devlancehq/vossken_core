package vault

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/internal/crypto"
)

// ConflictSuffix is added to the name of a conflict copy.
const ConflictSuffix = " (conflict copy)"

// ErrNoConflict: the record is not a conflict copy of an item that still exists.
var ErrNoConflict = &Error{Code: CodeNotFound, Msg: "There is no conflict to resolve"}

// ConflictVersion says which device wrote a version of an item, and when.
type ConflictVersion struct {
	Device string // device ID
	At     string // RFC 3339 UTC
}

// ConflictInfo is stored in a conflict copy. Merging writes both versions again
// under the merging device, so this is the only place their origin is kept.
type ConflictInfo struct {
	Kept  ConflictVersion // the version the item kept
	Other ConflictVersion // the version in the copy
}

// NewConflictInfo describes a merge of two concurrent versions.
func NewConflictInfo(winner, loser *Record) *ConflictInfo {
	of := func(r *Record) ConflictVersion {
		return ConflictVersion{Device: r.Meta.ModifiedBy, At: r.Meta.ModifiedAt}
	}
	return &ConflictInfo{Kept: of(winner), Other: of(loser)}
}

// decodeConflictInfo is strict: anything else stays an unknown key.
func decodeConflictInfo(raw json.RawMessage) (*ConflictInfo, bool) {
	ms, ok := parseObject(raw)
	if !ok || len(ms) != 2 {
		return nil, false
	}
	version := func(key string) (ConflictVersion, bool) {
		var v ConflictVersion
		obj, _ := lookup(ms, key)
		vs, ok := parseObject(obj)
		if !ok || len(vs) != 2 {
			return v, false
		}
		device, _ := lookup(vs, "device")
		at, _ := lookup(vs, "at")
		var err1, err2 error
		v.Device, err1 = decodeString(device)
		v.At, err2 = decodeString(at)
		if err1 != nil || err2 != nil || crypto.ValidateID(v.Device) != nil {
			return v, false
		}
		_, err := time.Parse(time.RFC3339Nano, v.At)
		return v, err == nil
	}
	kept, ok1 := version("kept")
	other, ok2 := version("other")
	return &ConflictInfo{Kept: kept, Other: other}, ok1 && ok2
}

func writeConflictInfo(b *bytes.Buffer, c *ConflictInfo) {
	version := func(v ConflictVersion) {
		b.WriteString(`{"device":`)
		writeJSON(b, v.Device)
		b.WriteString(`,"at":`)
		writeJSON(b, v.At)
		b.WriteByte('}')
	}
	b.WriteString(`,"conflict":{"kept":`)
	version(c.Kept)
	b.WriteString(`,"other":`)
	version(c.Other)
	b.WriteByte('}')
}

// setConflict replaces the conflict details, also ones this version couldn't read.
func (it *Item) setConflict(of string, info *ConflictInfo) {
	it.ConflictOf, it.Conflict = of, info
	it.extra = extraMembers(it.extra, map[string]bool{"conflict": true})
}

// Conflict is a conflict copy together with the item it belongs to.
type Conflict struct {
	Item *Record
	Copy *Record
}

// ConflictOf pairs a conflict copy with its item, or returns ErrNoConflict.
func ConflictOf(item, cp *Record) (Conflict, error) {
	if item == nil || cp == nil || item.Kind != RecordItem || cp.Kind != RecordItem ||
		cp.Item.ConflictOf == "" || cp.Item.ConflictOf != item.Meta.ID || item.Meta.ID == cp.Meta.ID {
		return Conflict{}, ErrNoConflict
	}
	return Conflict{Item: item, Copy: cp}, nil
}

// Conflicts returns every conflict copy whose item still exists, by item name.
func (t *Tree) Conflicts() []Conflict {
	var out []Conflict
	for _, r := range t.records {
		if r.Kind != RecordItem || r.Item.ConflictOf == "" {
			continue
		}
		if c, err := ConflictOf(t.records[r.Item.ConflictOf], r); err == nil {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b Conflict) int {
		if a.Item != b.Item {
			return t.byName(a.Item.Meta.ID, b.Item.Meta.ID)
		}
		return t.byName(a.Copy.Meta.ID, b.Copy.Meta.ID)
	})
	return out
}

// FieldPair is one row of a comparison: the field's index in the item and in the
// copy, or -1 where that version doesn't have it.
type FieldPair struct {
	Item, Copy int
	Same       bool
}

// ConflictDiff says what differs between the two versions, never the values.
type ConflictDiff struct {
	NameSame   bool
	FolderSame bool
	Fields     []FieldPair // the item's fields in order, then the copy's other fields
}

// Compare matches the fields of both versions by ID.
func (c Conflict) Compare() ConflictDiff {
	a, b := c.Item.Item, c.Copy.Item
	d := ConflictDiff{
		NameSame:   a.Name == originalName(b.Name),
		FolderSame: (a.FolderID == nil) == (b.FolderID == nil) && (a.FolderID == nil || *a.FolderID == *b.FolderID),
		Fields:     []FieldPair{},
	}
	used := make([]bool, len(b.Fields))
	for i, f := range a.Fields {
		p := FieldPair{Item: i, Copy: -1}
		for j, g := range b.Fields {
			if used[j] || f.ID != g.ID || (f.ID == "" && !sameField(f, g)) {
				continue
			}
			used[j] = true
			p.Copy, p.Same = j, sameField(f, g)
			break
		}
		d.Fields = append(d.Fields, p)
	}
	for j := range b.Fields {
		if !used[j] {
			d.Fields = append(d.Fields, FieldPair{Item: -1, Copy: j})
		}
	}
	return d
}

func sameField(a, b Field) bool {
	encode := func(f Field) []byte {
		if f.raw != nil {
			return bytes.Clone(f.raw)
		}
		var buf bytes.Buffer
		writeJSON(&buf, f.toJSON())
		return buf.Bytes()
	}
	x, y := encode(a), encode(b)
	defer crypto.Wipe(x)
	defer crypto.Wipe(y)
	return bytes.Equal(x, y)
}

func originalName(name string) string { return strings.TrimSuffix(name, ConflictSuffix) }

// Resolving. Each returns records to write together. Nothing is written here.

// KeepItem deletes the copy.
func (v *Vault) KeepItem(device string, c Conflict) ([]SealedRecord, error) {
	del, err := v.DeleteRecord(device, c.Copy)
	return []SealedRecord{del}, err
}

// KeepCopy gives the item the copy's content, read-only fields included, and
// deletes the copy. folderID is where the item goes.
func (v *Vault) KeepCopy(device string, c Conflict, folderID *string) ([]SealedRecord, error) {
	it := *c.Copy.Item
	it.Name, it.FolderID, it.CreatedAt = originalName(it.Name), folderID, c.Item.Item.CreatedAt
	it.setConflict(c.Item.Item.ConflictOf, c.Item.Item.Conflict)
	edit, err := v.sealItem(device, c.Item, &it)
	if err != nil {
		return nil, err
	}
	del, err := v.DeleteRecord(device, c.Copy)
	return []SealedRecord{edit, del}, err
}

// KeepBoth turns the copy into an item of its own.
func (v *Vault) KeepBoth(device string, c Conflict) ([]SealedRecord, error) {
	it := *c.Copy.Item
	it.setConflict("", nil)
	edit, err := v.sealItem(device, c.Copy, &it)
	return []SealedRecord{edit}, err
}

func (v *Vault) sealItem(device string, rec *Record, it *Item) (SealedRecord, error) {
	if err := validateItem(it); err != nil {
		return SealedRecord{}, err
	}
	pt, err := encodeItem(it)
	if err != nil {
		return SealedRecord{}, err
	}
	return v.sealEdit(device, rec, pt, false)
}
