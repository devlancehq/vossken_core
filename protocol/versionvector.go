package protocol

import (
	"bytes"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
)

// A version vector counts each device's changes to a record: {"<deviceId>":3,…}.
// Comparing two vectors shows whether one version follows the other or whether
// both were edited independently (a conflict), which a single revision number
// can't tell once devices edit offline.
//
// The canonical bytes are part of every record's AAD: sorted keys, no
// whitespace, plain decimal counters.

// MaxVersionVectorEntries caps the devices in one vector, so a crafted record
// can't force unbounded allocation. Raising it is safe; lowering it could reject
// records written earlier.
const MaxVersionVectorEntries = 1000

// maxVersionVectorBytes is the largest possible canonical encoding.
const maxVersionVectorBytes = 2 + MaxVersionVectorEntries*(1+IDSize*2+1+1+20) + (MaxVersionVectorEntries - 1)

var (
	// ErrInvalidVersionVector: malformed or non-canonical. In the vault file this
	// means TAMPERED; in a backup the record is skipped.
	ErrInvalidVersionVector = errors.New("invalid version vector")

	// ErrVersionVectorLimit: a counter would overflow or the vector would get too
	// many devices. Refusing is safer than wrapping, which would break ordering.
	ErrVersionVectorLimit = errors.New("version vector limit reached")
)

// Order is the result of comparing two version vectors.
type Order int

const (
	Equal      Order = iota // same history
	Before                  // a is older: b has seen everything a has, plus more
	After                   // a is newer
	Concurrent              // each has changes the other hasn't seen
)

func (o Order) String() string {
	switch o {
	case Equal:
		return "equal"
	case Before:
		return "before"
	case After:
		return "after"
	case Concurrent:
		return "concurrent"
	}
	return "Order(" + strconv.Itoa(int(o)) + ")"
}

type vvEntry struct {
	device  string
	counter uint64 // always ≥ 1
}

// VersionVector is immutable. The zero value is the empty vector.
type VersionVector struct {
	entries []vvEntry // sorted by device, unique, counters ≥ 1
}

// ParseVersionVector accepts only the canonical encoding, never another encoding
// of the same vector, because the bytes are part of the AAD. "{}" is refused too:
// every stored record was written at least once.
func ParseVersionVector(b []byte) (VersionVector, error) {
	if len(b) < 2 || len(b) > maxVersionVectorBytes || b[0] != '{' || b[len(b)-1] != '}' {
		return VersionVector{}, ErrInvalidVersionVector
	}
	body := b[1 : len(b)-1]
	if len(body) == 0 {
		return VersionVector{}, ErrInvalidVersionVector
	}

	const idLen = IDSize * 2
	var entries []vvEntry
	for {
		// "<32 hex>":
		if len(body) < 1+idLen+2 || body[0] != '"' || body[1+idLen] != '"' || body[2+idLen] != ':' {
			return VersionVector{}, ErrInvalidVersionVector
		}
		device := string(body[1 : 1+idLen])
		if ValidateID(device) != nil {
			return VersionVector{}, ErrInvalidVersionVector
		}
		body = body[3+idLen:]

		// 1–20 digits, no leading zero, at most MaxUint64.
		n := 0
		for n < len(body) && body[n] >= '0' && body[n] <= '9' {
			n++
		}
		if n == 0 || n > 20 || body[0] == '0' {
			return VersionVector{}, ErrInvalidVersionVector
		}
		counter, err := strconv.ParseUint(string(body[:n]), 10, 64)
		if err != nil {
			return VersionVector{}, ErrInvalidVersionVector
		}
		body = body[n:]

		// Strictly increasing keys: sorted and unique.
		if len(entries) > 0 && device <= entries[len(entries)-1].device {
			return VersionVector{}, ErrInvalidVersionVector
		}
		if len(entries) == MaxVersionVectorEntries {
			return VersionVector{}, ErrVersionVectorLimit
		}
		entries = append(entries, vvEntry{device, counter})

		if len(body) == 0 {
			break
		}
		if body[0] != ',' {
			return VersionVector{}, ErrInvalidVersionVector
		}
		body = body[1:]
	}

	v := VersionVector{entries: entries}
	// Defense in depth: the result must re-encode to exactly the input.
	if !bytes.Equal(v.Marshal(), b) {
		return VersionVector{}, ErrInvalidVersionVector
	}
	return v, nil
}

// Marshal returns the canonical encoding.
func (v VersionVector) Marshal() []byte {
	b := make([]byte, 0, 2+len(v.entries)*(IDSize*2+8))
	b = append(b, '{')
	for i, e := range v.entries {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, '"')
		b = append(b, e.device...)
		b = append(b, '"', ':')
		b = strconv.AppendUint(b, e.counter, 10)
	}
	return append(b, '}')
}

func (v VersionVector) String() string { return string(v.Marshal()) }

func (v VersionVector) Len() int { return len(v.entries) }

// Counter returns device's counter, or 0 if it isn't in v.
func (v VersionVector) Counter(device string) uint64 {
	if i, ok := v.find(device); ok {
		return v.entries[i].counter
	}
	return 0
}

// Bump returns a copy with device's counter increased by one. It refuses rather than overflow.
func (v VersionVector) Bump(device string) (VersionVector, error) {
	if err := ValidateID(device); err != nil {
		return VersionVector{}, err
	}
	i, found := v.find(device)
	if found {
		if v.entries[i].counter == math.MaxUint64 {
			return VersionVector{}, ErrVersionVectorLimit
		}
		out := slices.Clone(v.entries)
		out[i].counter++
		return VersionVector{entries: out}, nil
	}
	if len(v.entries) >= MaxVersionVectorEntries {
		return VersionVector{}, ErrVersionVectorLimit
	}
	out := make([]vvEntry, 0, len(v.entries)+1)
	out = append(out, v.entries[:i]...)
	out = append(out, vvEntry{device, 1})
	out = append(out, v.entries[i:]...)
	return VersionVector{entries: out}, nil
}

func (a VersionVector) Compare(b VersionVector) Order {
	aAhead, bAhead := false, false
	i, j := 0, 0
	for i < len(a.entries) || j < len(b.entries) {
		switch {
		case j == len(b.entries) || (i < len(a.entries) && a.entries[i].device < b.entries[j].device):
			aAhead = true // device only in a
			i++
		case i == len(a.entries) || b.entries[j].device < a.entries[i].device:
			bAhead = true
			j++
		default:
			if a.entries[i].counter > b.entries[j].counter {
				aAhead = true
			} else if b.entries[j].counter > a.entries[i].counter {
				bAhead = true
			}
			i++
			j++
		}
		if aAhead && bAhead {
			return Concurrent
		}
	}
	switch {
	case aAhead:
		return After
	case bAhead:
		return Before
	}
	return Equal
}

// Merge returns the counter-by-counter maximum of a and b. To resolve a
// conflict, call Merge(local, remote).Bump(thisDevice).
func Merge(a, b VersionVector) (VersionVector, error) {
	out := make([]vvEntry, 0, max(len(a.entries), len(b.entries)))
	i, j := 0, 0
	for i < len(a.entries) || j < len(b.entries) {
		var e vvEntry
		switch {
		case j == len(b.entries) || (i < len(a.entries) && a.entries[i].device < b.entries[j].device):
			e = a.entries[i]
			i++
		case i == len(a.entries) || b.entries[j].device < a.entries[i].device:
			e = b.entries[j]
			j++
		default:
			e = vvEntry{a.entries[i].device, max(a.entries[i].counter, b.entries[j].counter)}
			i++
			j++
		}
		if len(out) == MaxVersionVectorEntries {
			return VersionVector{}, ErrVersionVectorLimit
		}
		out = append(out, e)
	}
	return VersionVector{entries: out}, nil
}

// find returns the index of device, or where it would be inserted.
func (v VersionVector) find(device string) (int, bool) {
	return slices.BinarySearchFunc(v.entries, device, func(e vvEntry, d string) int {
		return strings.Compare(e.device, d)
	})
}
