package crypto

import (
	"errors"
	"testing"
)

func TestRandomBytes(t *testing.T) {
	for _, n := range []int{0, 1, 16, 24, 32, 1000} {
		if got := len(RandomBytes(n)); got != n {
			t.Errorf("RandomBytes(%d) returned %d bytes", n, got)
		}
	}
	// Two 32-byte draws being equal would mean the source is broken.
	if a, b := RandomBytes(32), RandomBytes(32); string(a) == string(b) {
		t.Fatal("two random draws are equal")
	}
}

func TestRandomBytesNegativePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic")
		}
	}()
	RandomBytes(-1)
}

func TestNewID(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		id := NewID()
		if err := ValidateID(id); err != nil {
			t.Fatalf("NewID produced invalid ID %q: %v", id, err)
		}
		if seen[id] {
			t.Fatalf("duplicate ID %q", id)
		}
		seen[id] = true
	}
}

func TestValidateID(t *testing.T) {
	tests := []struct {
		name string
		id   string
		ok   bool
	}{
		{"valid", "0123456789abcdef0123456789abcdef", true},
		{"empty", "", false},
		{"too short", "0123456789abcdef0123456789abcde", false},
		{"too long", "0123456789abcdef0123456789abcdef0", false},
		{"upper case", "0123456789ABCDEF0123456789abcdef", false},
		{"non-hex letter", "0123456789abcdeg0123456789abcdef", false},
		{"pipe", "0123456789abcdef|123456789abcdef", false},
		{"space", "0123456789abcdef 123456789abcdef", false},
		{"multibyte", "0123456789abcdef0123456789abcdé", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateID(tt.id)
			if tt.ok && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("want ErrInvalidArgument, got %v", err)
			}
		})
	}
}

func TestWipe(t *testing.T) {
	b := []byte{1, 2, 3, 4}
	Wipe(b)
	for _, x := range b {
		if x != 0 {
			t.Fatal("not wiped")
		}
	}
	Wipe(nil) // must not panic
}
