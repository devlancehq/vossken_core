package crypto

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// Decided test vectors.
var secretKeyVectors = []struct{ hex, display string }{
	{"00000000000000000000000000000000", "V1-0000-0000-0000-0000-0000-0000-0040"},
	{"000102030405060708090a0b0c0d0e0f", "V1-000G-40R4-0M30-E209-185G-R38E-1Z0M"},
	{"8f3a1c55e09b7d2246aa19c0f3b8e571", "V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512"},
}

func TestSecretKeyVectors(t *testing.T) {
	for _, v := range secretKeyVectors {
		key := unhex(t, v.hex)
		got, err := FormatSecretKey(key)
		if err != nil || string(got) != v.display {
			t.Fatalf("Format(%s) = %q, %v; want %q", v.hex, got, err, v.display)
		}
		back, err := ParseSecretKey([]byte(v.display))
		if err != nil || !bytes.Equal(back, key) {
			t.Fatalf("Parse(%s) = %x, %v; want %s", v.display, back, err, v.hex)
		}
	}
}

func TestSecretKeyRandomRoundTrip(t *testing.T) {
	for range 500 {
		key := NewSecretKey()
		d, err := FormatSecretKey(key)
		if err != nil || len(d) != secretKeyDisplayLen {
			t.Fatalf("Format: %q, %v", d, err)
		}
		back, err := ParseSecretKey(d)
		if err != nil || !bytes.Equal(back, key) {
			t.Fatalf("round trip failed for %x: %v", key, err)
		}
	}
}

func TestParseSecretKeyAccepts(t *testing.T) {
	want := unhex(t, "8f3a1c55e09b7d2246aa19c0f3b8e571")
	for _, in := range []string{
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512",
		"v1-hwx1-rnf0-kdyj-4hna-370f-7e75-e512",                                    // lower case
		"V1HWX1RNF0KDYJ4HNA370F7E75E512",                                           // no separators
		"V1 HWX1 RNF0 KDYJ 4HNA 370F 7E75 E512",                                    // spaces
		"  V1--HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512  ",                               // extra separators
		"V1-HWXI-RNFO-KDYJ-4HNA-37OF-7E75-E5L2",                                    // O→0, I/L→1
		"VL-hwxl-rnfo-kdyj-4hna-370f-7e75-e5i2",                                    // aliases in prefix, mixed
		"\t V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512\r\n",                             // surrounding whitespace
		"\u00a0V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512\u00a0",                        // surrounding no-break space
		"V1\u00a0HWX1\u00a0RNF0\u00a0KDYJ\u00a04HNA\u00a0370F\u00a07E75\u00a0E512", // inner U+00A0
		"V1\u2010HWX1\u2011RNF0\u2012KDYJ\u20134HNA\u2014370F\u20157E75\u2212E512", // Unicode dashes and minus
		"V1 \u2013 HWX1\u2013RNF0-KDYJ 4HNA\u00a0370F\u20147E75 E512",              // mixed separators
	} {
		got, err := ParseSecretKey([]byte(in))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("Parse(%q) = %x, %v", in, got, err)
		}
	}
}

func TestParseSecretKeyRejects(t *testing.T) {
	typo := []string{
		"",
		"V1",
		"V1-",
		"HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512",           // missing prefix
		"X1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512",        // wrong prefix letter
		"V0-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512",        // version 0
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E51",         // 27 chars
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5122",       // 29 chars
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E513",        // checksum
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5U2",        // U not in alphabet
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5*2",        // symbol
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\x002",     // NUL
		"V1-HWX1_RNF0-KDYJ-4HNA-370F-7E75-E512",        // '_' is not a separator
		"V1-HWX1\tRNF0-KDYJ-4HNA-370F-7E75-E512",       // tab is not a separator
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E51é",        // non-ASCII
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\u20162",   // U+2016 is not a dash
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\u200f2",   // U+200F is not a separator
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\u20092",   // inner thin space is not a separator
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\n2",       // inner newline
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\xff2",     // invalid UTF-8
		"V1-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E5\xe2\x802", // truncated UTF-8 dash
		"\u2013",
	}
	for _, in := range typo {
		_, err := ParseSecretKey([]byte(in))
		if !errors.Is(err, ErrInvalidArgument) || !strings.Contains(err.Error(), "This Secret Key has a typo") {
			t.Errorf("Parse(%q): want typo error, got %v", in, err)
		}
	}
	for _, in := range []string{"V2-HWX1-RNF0-KDYJ-4HNA-370F-7E75-E512", "v9-abcd"} {
		if _, err := ParseSecretKey([]byte(in)); !errors.Is(err, ErrNeedsNewerVersion) {
			t.Errorf("Parse(%q): want ErrNeedsNewerVersion, got %v", in, err)
		}
	}
	if _, err := FormatSecretKey(make([]byte, 15)); !errors.Is(err, ErrInvalidArgument) {
		t.Error("Format accepted a 15-byte key")
	}
}

// Typo detection with a 12-bit checksum is probabilistic (~1/4096 miss rate
// per wrong key). This test pins the measured behaviour: all adjacent swaps
// are caught, and single substitutions are caught except for very rare cases,
// which then decode to a DIFFERENT key (never silently the right one).
func TestParseSecretKeyTypoDetection(t *testing.T) {
	missed, total := 0, 0
	for _, v := range secretKeyVectors {
		key := unhex(t, v.hex)
		data := []byte(strings.ReplaceAll(v.display[3:], "-", ""))
		for i := range data {
			for j := range len(crockfordAlphabet) {
				c := crockfordAlphabet[j]
				if c == data[i] {
					continue
				}
				bad := bytes.Clone(data)
				bad[i] = c
				total++
				got, err := ParseSecretKey(append([]byte("V1"), bad...))
				if err == nil {
					missed++
					if bytes.Equal(got, key) {
						t.Fatalf("typo decoded to the original key")
					}
				}
			}
			if i+1 < len(data) && data[i] != data[i+1] {
				bad := bytes.Clone(data)
				bad[i], bad[i+1] = bad[i+1], bad[i]
				if _, err := ParseSecretKey(append([]byte("V1"), bad...)); err == nil {
					t.Errorf("adjacent swap at %d not detected for %s", i, v.display)
				}
			}
		}
	}
	t.Logf("single substitutions not detected: %d of %d", missed, total)
	if missed > 5 {
		t.Fatalf("too many undetected typos: %d of %d", missed, total)
	}
}

func FuzzParseSecretKey(f *testing.F) {
	for _, v := range secretKeyVectors {
		f.Add([]byte(v.display))
	}
	f.Add([]byte("V2-0000"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, in []byte) {
		key, err := ParseSecretKey(in)
		if err != nil {
			if !errors.Is(err, ErrInvalidArgument) && !errors.Is(err, ErrNeedsNewerVersion) {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		if len(key) != SecretKeySize {
			t.Fatalf("parsed key has %d bytes", len(key))
		}
		d, err := FormatSecretKey(key)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseSecretKey(d)
		if err != nil || !bytes.Equal(again, key) {
			t.Fatal("format/parse not stable")
		}
	})
}
