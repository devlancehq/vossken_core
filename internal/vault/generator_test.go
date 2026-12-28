package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/rand/v2"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// Deterministic tests: the rules, with injected byte sources (never flaky).
// Production uses only cryptoByte (crypto/rand); GeneratePassword has no way
// to take another source.

// script returns a source that yields exactly bs, then fails the test.
func script(t *testing.T, bs ...byte) (byteSource, func() int) {
	t.Helper()
	i := 0
	return func() byte {
		if i >= len(bs) {
			t.Fatalf("source exhausted after %d bytes", len(bs))
		}
		i++
		return bs[i-1]
	}, func() int { return i }
}

// seeded is a reproducible pseudo-random source (tests only).
func seeded(seed byte) byteSource {
	var key [32]byte
	key[0] = seed
	r := rand.New(rand.NewChaCha8(key))
	return func() byte { return byte(r.Uint32()) }
}

func TestUniformIndexRejectsLastBlock(t *testing.T) {
	for _, tc := range []struct {
		n     int
		bytes []byte
		want  int
	}{
		{62, []byte{248, 255, 61}, 61}, // 256 % 62 = 8: 248…255 rejected
		{62, []byte{247}, 61},          // last accepted byte
		{10, []byte{250, 251, 252, 253, 254, 255, 9}, 9},
		{36, []byte{252, 0}, 0},
		{256, []byte{255}, 255}, // nothing to reject
		{1, []byte{200}, 0},
	} {
		src, used := script(t, tc.bytes...)
		if got := uniformIndex(tc.n, src); got != tc.want || used() != len(tc.bytes) {
			t.Errorf("n=%d %v: got %d after %d bytes", tc.n, tc.bytes, got, used())
		}
	}
}

// A draw missing a chosen class is thrown away WHOLE and drawn again — no
// character is forced into a position, patched or moved.
func TestGeneratePasswordRedrawsWholePassword(t *testing.T) {
	opts := PasswordOptions{Length: 8, Lower: true, Digits: true} // alphabet a–z0–9 (36)
	// Draw 1: "aaaaaaaa" (no digit) → rejected. Draw 2: "bcdefgh0".
	src, used := script(t, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 26)
	pw, err := generatePassword(opts, src)
	if err != nil || string(pw) != "bcdefgh0" || used() != 16 {
		t.Fatalf("got %q after %d bytes, %v", pw, used(), err)
	}
	// A valid first draw is returned exactly as drawn (the digit stays first).
	src, used = script(t, 26, 0, 0, 0, 0, 0, 0, 0)
	if pw, _ := generatePassword(opts, src); string(pw) != "0aaaaaaa" || used() != 8 {
		t.Fatalf("got %q after %d bytes", pw, used())
	}
	// Rejected bytes inside a draw don't shift or force anything either.
	src, _ = script(t, 252, 26, 0, 0, 0, 0, 0, 0, 0)
	if pw, _ := generatePassword(opts, src); string(pw) != "0aaaaaaa" {
		t.Fatalf("got %q", pw)
	}
}

// Every chosen class appears, nothing else does — for every combination.
func TestGeneratePasswordEveryClassWhenOn(t *testing.T) {
	sets := []string{lowerChars, upperChars, digitChars, symbolChars}
	for mask := 1; mask < 16; mask++ {
		o := PasswordOptions{Lower: mask&1 != 0, Upper: mask&2 != 0, Digits: mask&4 != 0, Symbols: mask&8 != 0}
		allowed := ""
		for i, set := range sets {
			if mask&(1<<i) != 0 {
				allowed += set
			}
		}
		src := seeded(byte(mask))
		for _, length := range []int{8, 9, 33, 64} {
			o.Length = length
			for range 200 {
				pw, err := generatePassword(o, src)
				if err != nil || len(pw) != length {
					t.Fatalf("%+v: %q %v", o, pw, err)
				}
				if strings.Trim(string(pw), allowed) != "" {
					t.Fatalf("%+v: %q has a character of a class that is off", o, pw)
				}
				for i, set := range sets {
					if mask&(1<<i) != 0 && !strings.ContainsAny(string(pw), set) {
						t.Fatalf("%+v: %q lacks a chosen class", o, pw)
					}
				}
			}
		}
	}
}

// No forced positions, with a fixed seed: deterministic, so a failure is a
// real change in the algorithm, never chance.
func TestGeneratePasswordNoForcedPositionsSeeded(t *testing.T) {
	if chi := positionChi(t, 80000, seeded(42)); chi > 24.3 { // p = 0.001 for χ²(7)
		t.Fatalf("positions differ (chi-square %.1f)", chi)
	}
}

// Statistical tests on the real source (crypto/rand). The thresholds give a
// false-failure rate of about 1e-9 per test (χ² critical values: 7 df → 55.87,
// 61 df → 152.02). A real bug such as modulo bias gives values far above them.

// positionChi: χ² homogeneity of "is a digit" over the 8 positions. The
// k-th password contributes ONLY position k % 8, so every sample comes from
// a different password (positions inside one password are correlated by
// the every-class rule, which would inflate χ²).
func positionChi(t *testing.T, n int, src byteSource) float64 {
	t.Helper()
	opts := PasswordOptions{Length: 8, Lower: true, Upper: true, Digits: true, Symbols: true}
	var digits, samples [8]int
	for k := range n {
		pw, err := generatePassword(opts, src)
		if err != nil {
			t.Fatal(err)
		}
		pos := k % 8
		samples[pos]++
		if c := pw[pos]; c >= '0' && c <= '9' {
			digits[pos]++
		}
	}
	total := 0
	for _, d := range digits {
		total += d
	}
	p := float64(total) / float64(n)
	chi := 0.0
	for i := range digits {
		m := float64(samples[i])
		expYes, expNo := m*p, m*(1-p)
		dy := float64(digits[i]) - expYes
		chi += dy*dy/expYes + dy*dy/expNo
	}
	return chi
}

func TestGeneratePasswordNoForcedPositions(t *testing.T) {
	if chi := positionChi(t, 80000, cryptoByte); chi > 56 || math.IsNaN(chi) {
		t.Fatalf("positions differ (chi-square %.1f)", chi)
	}
}

// Characters are uniform (catches modulo bias: 256 % 62 != 0 would favour
// the first 8 indexes by ~25%). Draws uniformIndex directly: independent
// samples, no every-class conditioning.
func TestUniformIndexUniform(t *testing.T) {
	const n, k = 62, 128000
	var counts [n]int
	for range k {
		counts[uniformIndex(n, cryptoByte)]++
	}
	exp := float64(k) / n
	chi := 0.0
	for _, c := range counts {
		d := float64(c) - exp
		chi += d * d / exp
	}
	if chi > 153 || math.IsNaN(chi) {
		t.Fatalf("chi-square %.1f: not uniform", chi)
	}
}

// ---------------------------------------------------------------------------
// Passphrases (EFF large word list) and No look-alikes .

func TestEFFWordListPinned(t *testing.T) {
	sum := sha256.Sum256([]byte(effLargeWordlist))
	if hex.EncodeToString(sum[:]) != "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e" {
		t.Fatal("embedded EFF large word list changed")
	}
	if len(effWords) != 7776 || effWords[0] != "abacus" || effWords[7775] != "zoom" {
		t.Fatal("word list not parsed")
	}
	seen := map[string]bool{}
	for _, w := range effWords {
		if seen[w] || strings.Trim(w, "abcdefghijklmnopqrstuvwxyz-") != "" || w[0] < 'a' || w[0] > 'z' {
			t.Fatalf("unexpected word %q", w)
		}
		seen[w] = true
	}
}

func TestUniformIndexNRejectsLastBlock(t *testing.T) {
	// 65536 % 7776 = 3328: values ≥ 62208 (0xF300) are rejected.
	src, used := script(t, 0xF3, 0x00, 0xF2, 0xFF)
	if got := uniformIndexN(7776, src); got != 62207%7776 || used() != 4 {
		t.Fatalf("got %d after %d bytes", got, used())
	}
}

func TestGeneratePassphraseShape(t *testing.T) {
	in := map[string]bool{}
	for _, w := range effWords {
		in[w] = true
	}
	for _, tc := range []struct {
		o               PasswordOptions
		sep             string
		capital, number bool
	}{
		{PasswordOptions{Mode: ModePassphrase, Words: 5, Capitalize: true, AddNumber: true, Hyphens: true}, "-", true, true},
		{PasswordOptions{Mode: ModePassphrase, Words: 3}, " ", false, false},
		{PasswordOptions{Mode: ModePassphrase, Words: 10, AddNumber: true}, " ", false, true},
	} {
		for seed := byte(0); seed < 50; seed++ {
			pw, err := generatePassword(tc.o, seeded(seed))
			if err != nil {
				t.Fatal(err)
			}
			s := string(pw)
			// Split on the separator; with hyphens, list words like "t-shirt" add parts.
			parts := strings.Split(s, tc.sep)
			if tc.sep == " " && len(parts) != tc.o.Words {
				t.Fatalf("%q: %d words", s, len(parts))
			}
			caps, digits := 0, 0
			for _, r := range s {
				switch {
				case r >= 'A' && r <= 'Z':
					caps++
				case r >= '0' && r <= '9':
					digits++
				}
			}
			if caps != map[bool]int{true: 1}[tc.capital] || digits != map[bool]int{true: 1}[tc.number] {
				t.Fatalf("%q: %d capitals, %d digits", s, caps, digits)
			}
			if tc.sep == " " {
				for _, p := range parts {
					if !in[strings.ToLower(strings.TrimRight(p, "0123456789"))] {
						t.Fatalf("%q: %q not in the list", s, p)
					}
				}
			}
		}
	}
}

func TestGeneratePassphraseDeterministic(t *testing.T) {
	// Words: index 0 (abacus) and 7775 (zoom) and 1 (abdomen); capital on word
	// 2, digit 7 after word 0.
	src, used := script(t,
		0x00, 0x00, // 0 → abacus
		0x1E, 0x5F, // 7775 → zoom
		0x00, 0x01, // 1 → abdomen
		2, // capital: word index 2 (256 % 3 = 1: 255 rejected, 2 ok)
		0, // number after word 0
		7, // digit 7
	)
	pw, err := generatePassword(PasswordOptions{Mode: ModePassphrase, Words: 3, Capitalize: true, AddNumber: true, Hyphens: true}, src)
	if err != nil || string(pw) != "abacus7-zoom-Abdomen" || used() != 9 {
		t.Fatalf("%q %v after %d bytes", pw, err, used())
	}
}

func TestNoLookAlikes(t *testing.T) {
	o := PasswordOptions{Length: 64, Lower: true, Upper: true, Digits: true, Symbols: true, NoLookAlikes: true}
	for seed := byte(0); seed < 100; seed++ {
		pw, err := generatePassword(o, seeded(seed))
		if err != nil {
			t.Fatal(err)
		}
		if strings.ContainsAny(string(pw), lookAlikes) {
			t.Fatalf("%q has a look-alike", pw)
		}
	}
	// Ignored in passphrase mode; the default input (no "mode") is random.
	if pw, err := GeneratePassword(PasswordOptions{Length: 8, Digits: true}); err != nil || len(pw) != 8 {
		t.Fatalf("v0.5 input: %q %v", pw, err)
	}
}

func TestGeneratorRefusesBadModesAndWords(t *testing.T) {
	for _, o := range []PasswordOptions{
		{Mode: "diceware", Length: 20, Lower: true},
		{Mode: ModePassphrase, Words: 2},
		{Mode: ModePassphrase, Words: 11},
		{Mode: ModePassphrase}, // words missing
	} {
		if _, err := GeneratePassword(o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	// A passphrase ignores the random options (the app sends both sets).
	if _, err := GeneratePassword(PasswordOptions{Mode: ModePassphrase, Words: 5, Length: 0}); err != nil {
		t.Fatal(err)
	}
}
