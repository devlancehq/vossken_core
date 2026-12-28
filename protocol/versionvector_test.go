package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

// Device IDs in sorted order.
const (
	devA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	devB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	devC = "cccccccccccccccccccccccccccccccc"
)

// vv builds a vector from device/counter pairs via Bump (test helper).
func vv(t testing.TB, pairs ...any) VersionVector {
	t.Helper()
	var v VersionVector
	for i := 0; i < len(pairs); i += 2 {
		dev, n := pairs[i].(string), pairs[i+1].(int)
		for range n {
			var err error
			if v, err = v.Bump(dev); err != nil {
				t.Fatal(err)
			}
		}
	}
	return v
}

func TestCompare(t *testing.T) {
	tests := []struct {
		name string
		a, b VersionVector
		want Order
	}{
		{"both empty", vv(t), vv(t), Equal},
		{"same", vv(t, devA, 2, devB, 1), vv(t, devA, 2, devB, 1), Equal},
		{"empty before any", vv(t), vv(t, devA, 1), Before},
		{"any after empty", vv(t, devA, 1), vv(t), After},
		{"lower counter", vv(t, devA, 1), vv(t, devA, 2), Before},
		{"higher counter", vv(t, devA, 3), vv(t, devA, 2), After},
		{"b has extra device", vv(t, devA, 2), vv(t, devA, 2, devB, 1), Before},
		{"a has extra device", vv(t, devA, 2, devC, 1), vv(t, devA, 2), After},
		{"disjoint devices", vv(t, devA, 1), vv(t, devB, 1), Concurrent},
		{"crossed counters", vv(t, devA, 2, devB, 1), vv(t, devA, 1, devB, 2), Concurrent},
		{"extra device vs higher counter", vv(t, devA, 1, devC, 1), vv(t, devA, 2), Concurrent},
		{"after on all", vv(t, devA, 5, devB, 5, devC, 5), vv(t, devA, 4, devB, 5, devC, 1), After},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.a.Compare(tt.b); got != tt.want {
				t.Fatalf("Compare = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMarshalCanonical(t *testing.T) {
	v := vv(t, devC, 1, devA, 12, devB, 3) // bumped out of order
	want := `{"` + devA + `":12,"` + devB + `":3,"` + devC + `":1}`
	if got := v.String(); got != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
	if got := (VersionVector{}).String(); got != "{}" {
		t.Fatalf("empty: %s", got)
	}
	if v.Counter(devA) != 12 || v.Counter(devB) != 3 || v.Counter("dddddddddddddddddddddddddddddddd") != 0 || v.Len() != 3 {
		t.Fatal("Counter/Len wrong")
	}
}

func TestParseAccepts(t *testing.T) {
	for _, in := range []string{
		`{"` + devA + `":1}`,
		`{"` + devA + `":1,"` + devB + `":2}`,
		`{"` + devA + `":18446744073709551615}`, // MaxUint64
		`{"0123456789abcdef0123456789abcdef":42,"` + devA + `":7}`,
	} {
		v, err := ParseVersionVector([]byte(in))
		if err != nil {
			t.Errorf("Parse(%s): %v", in, err)
			continue
		}
		if v.String() != in {
			t.Errorf("round trip: %s → %s", in, v)
		}
	}
}

func TestParseRejects(t *testing.T) {
	a, b := `"`+devA+`"`, `"`+devB+`"`
	for name, in := range map[string]string{
		"empty input":       ``,
		"empty object":      `{}`,
		"null":              `null`,
		"array":             `[]`,
		"just brace":        `{`,
		"space after brace": `{ ` + a + `:1}`,
		"space after colon": `{` + a + `: 1}`,
		"space after comma": `{` + a + `:1, ` + b + `:1}`,
		"trailing newline":  `{` + a + `:1}` + "\n",
		"BOM":               "\ufeff{" + a + `:1}`,
		"unsorted":          `{` + b + `:1,` + a + `:1}`,
		"duplicate":         `{` + a + `:1,` + a + `:2}`,
		"trailing comma":    `{` + a + `:1,}`,
		"leading comma":     `{,` + a + `:1}`,
		"zero counter":      `{` + a + `:0}`,
		"leading zero":      `{` + a + `:01}`,
		"negative":          `{` + a + `:-1}`,
		"float":             `{` + a + `:1.0}`,
		"exponent":          `{` + a + `:1e3}`,
		"string counter":    `{` + a + `:"1"}`,
		"null counter":      `{` + a + `:null}`,
		"object counter":    `{` + a + `:{}}`,
		"overflow":          `{` + a + `:18446744073709551616}`,
		"21 digits":         `{` + a + `:100000000000000000000}`,
		"upper-case id":     `{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA":1}`,
		"short id":          `{"aaaa":1}`,
		"long id":           `{"` + devA + `a":1}`,
		"escaped id":        `{"\u0061aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":1}`,
		"pipe in id":        `{"aaaaaaaaaaaaaaaa|aaaaaaaaaaaaaaa":1}`,
		"missing counter":   `{` + a + `:}`,
		"missing colon":     `{` + a + `1}`,
		"single quotes":     `{'` + devA + `':1}`,
		"unquoted key":      `{` + devA + `:1}`,
		"nested object":     `{"x":{` + a + `:1}}`,
		"garbage after":     `{` + a + `:1}x`,
	} {
		if _, err := ParseVersionVector([]byte(in)); !errors.Is(err, ErrInvalidVersionVector) {
			t.Errorf("%s: Parse(%q) = %v, want ErrInvalidVersionVector", name, in, err)
		}
	}
}

func manyDevices(n int) []string {
	devs := make([]string, n)
	for i := range devs {
		devs[i] = fmt.Sprintf("%032x", i+1) // sorted, valid IDs
	}
	return devs
}

func vectorOf(devs []string) string {
	parts := make([]string, len(devs))
	for i, d := range devs {
		parts[i] = `"` + d + `":1`
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func TestEntryLimit(t *testing.T) {
	devs := manyDevices(MaxVersionVectorEntries + 1)

	full, err := ParseVersionVector([]byte(vectorOf(devs[:MaxVersionVectorEntries])))
	if err != nil || full.Len() != MaxVersionVectorEntries {
		t.Fatalf("exactly the max must parse: %v", err)
	}
	if _, err := ParseVersionVector([]byte(vectorOf(devs))); err == nil {
		t.Fatal("max+1 entries parsed")
	}
	if _, err := full.Bump(devs[MaxVersionVectorEntries]); !errors.Is(err, ErrVersionVectorLimit) {
		t.Fatalf("Bump new device on full vector: %v", err)
	}
	if _, err := full.Bump(devs[0]); err != nil {
		t.Fatalf("Bump existing device on full vector must work: %v", err)
	}
	other := vv(t, devs[MaxVersionVectorEntries], 1)
	if _, err := Merge(full, other); !errors.Is(err, ErrVersionVectorLimit) {
		t.Fatalf("Merge past the limit: %v", err)
	}
	// The largest possible encoding still fits the byte limit.
	maxCounter := strings.ReplaceAll(vectorOf(devs[:MaxVersionVectorEntries]), ":1", ":18446744073709551615")
	if len(maxCounter) != maxVersionVectorBytes {
		t.Fatalf("maxVersionVectorBytes = %d, largest encoding = %d", maxVersionVectorBytes, len(maxCounter))
	}
	if _, err := ParseVersionVector([]byte(maxCounter)); err != nil {
		t.Fatalf("largest encoding rejected: %v", err)
	}
}

func TestBumpOverflow(t *testing.T) {
	v, err := ParseVersionVector([]byte(`{"` + devA + `":18446744073709551615}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Bump(devA); !errors.Is(err, ErrVersionVectorLimit) {
		t.Fatalf("want ErrVersionVectorLimit, got %v", err)
	}
	if v.Counter(devA) != math.MaxUint64 {
		t.Fatal("original changed")
	}
	// Other devices can still be bumped.
	if _, err := v.Bump(devB); err != nil {
		t.Fatal(err)
	}
}

func TestBumpInvalidDevice(t *testing.T) {
	for _, d := range []string{"", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "x|y"} {
		if _, err := (VersionVector{}).Bump(d); !errors.Is(err, ErrInvalidID) {
			t.Errorf("Bump(%q): %v", d, err)
		}
	}
}

func TestImmutable(t *testing.T) {
	a := vv(t, devA, 1, devB, 1)
	before := a.String()
	if _, err := a.Bump(devA); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Bump(devC); err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(a, vv(t, devA, 9)); err != nil {
		t.Fatal(err)
	}
	if a.String() != before {
		t.Fatalf("vector changed: %s → %s", before, a)
	}
}

// randomVV draws from a small device pool with small counters so that
// equal, before, after and concurrent pairs all occur often.
func randomVV(r *rand.Rand) VersionVector {
	pool := []string{devA, devB, devC, "dddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"}
	var v VersionVector
	for _, d := range pool {
		if r.IntN(2) == 0 {
			continue
		}
		c := uint64(1 + r.IntN(4))
		if r.IntN(20) == 0 {
			c = math.MaxUint64 - uint64(r.IntN(2))
		}
		v.entries = append(v.entries, vvEntry{d, c})
	}
	return v
}

func mustMerge(t *testing.T, a, b VersionVector) VersionVector {
	t.Helper()
	m, err := Merge(a, b)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func inverse(o Order) Order {
	switch o {
	case Before:
		return After
	case After:
		return Before
	}
	return o
}

func TestMergeProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2)) // fixed seed: reproducible
	seen := map[Order]int{}
	for range 5000 {
		a, b, c := randomVV(r), randomVV(r), randomVV(r)
		ab, ba := mustMerge(t, a, b), mustMerge(t, b, a)

		if ab.String() != ba.String() {
			t.Fatalf("not commutative: %s, %s", a, b)
		}
		if l, rr := mustMerge(t, ab, c), mustMerge(t, a, mustMerge(t, b, c)); l.String() != rr.String() {
			t.Fatalf("not associative: %s, %s, %s", a, b, c)
		}
		if mustMerge(t, a, a).String() != a.String() {
			t.Fatalf("not idempotent: %s", a)
		}
		// The merge has seen both inputs.
		for _, x := range []VersionVector{a, b} {
			if o := ab.Compare(x); o != After && o != Equal {
				t.Fatalf("merge %s vs input %s: %v", ab, x, o)
			}
		}
		// Compare is antisymmetric and Equal means same bytes.
		o := a.Compare(b)
		seen[o]++
		if b.Compare(a) != inverse(o) {
			t.Fatalf("Compare not antisymmetric: %s, %s", a, b)
		}
		if (o == Equal) != (a.String() == b.String()) {
			t.Fatalf("Equal disagrees with bytes: %s, %s", a, b)
		}
		// Merge + bump is strictly newer than both sides (conflict resolution).
		if bumped, err := ab.Bump(devA); err == nil {
			if bumped.Compare(a) != After || bumped.Compare(b) != After {
				t.Fatalf("Merge(a,b).Bump not after both: %s, %s", a, b)
			}
		} else if !errors.Is(err, ErrVersionVectorLimit) {
			t.Fatal(err)
		}
		// Canonical round trip.
		if a.Len() > 0 {
			p, err := ParseVersionVector(a.Marshal())
			if err != nil || p.String() != a.String() {
				t.Fatalf("round trip %s: %v", a, err)
			}
		}
	}
	for _, o := range []Order{Equal, Before, After, Concurrent} {
		if seen[o] == 0 {
			t.Errorf("generator never produced %v", o)
		}
	}
}

// Our canonical form must equal what encoding/json produces for the same map
// (sorted keys, no spaces) — an independent check of the encoding.
func TestMarshalMatchesEncodingJSON(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 1000 {
		v := randomVV(r)
		m := map[string]uint64{}
		for _, e := range v.entries {
			m[e.device] = e.counter
		}
		std, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(std, v.Marshal()) {
			t.Fatalf("encoding/json %s != ours %s", std, v)
		}
	}
}

func FuzzParseVersionVector(f *testing.F) {
	f.Add([]byte(`{"` + devA + `":1,"` + devB + `":18446744073709551615}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"` + devA + `":01}`))
	f.Add([]byte(`{ "` + devA + `" : 1 }`))
	f.Fuzz(func(t *testing.T, in []byte) {
		v, err := ParseVersionVector(in)
		if err != nil {
			if !errors.Is(err, ErrInvalidVersionVector) && !errors.Is(err, ErrVersionVectorLimit) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if !bytes.Equal(v.Marshal(), in) {
			t.Fatalf("accepted non-canonical input %q", in)
		}
		// Accepted input must mean the same to encoding/json.
		var m map[string]uint64
		if err := json.Unmarshal(in, &m); err != nil || len(m) != v.Len() {
			t.Fatalf("encoding/json disagrees on %q: %v", in, err)
		}
		for d, c := range m {
			if v.Counter(d) != c {
				t.Fatalf("counter mismatch for %s", d)
			}
		}
	})
}
