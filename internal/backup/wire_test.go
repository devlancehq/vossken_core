package backup

import (
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// The server header (vault.Header.Wire, core/protocol) and the backup file's header are the
// same canonical bytes: one header format, one hash.
func TestBackupHeaderEqualsWireHeader(t *testing.T) {
	v, _, err := vault.Create([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	h := v.Header()
	if got, want := string(encodeHeader(h)), h.Wire(); got != want {
		t.Fatalf("backup header %s\nwire header   %s", got, want)
	}
}
