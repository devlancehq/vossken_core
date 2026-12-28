package crypto

import (
	"encoding/hex"
	"strings"
	"testing"
)

// unhex decodes hex, ignoring spaces (so long RFC values can be split).
func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex in test: %v", err)
	}
	return b
}
