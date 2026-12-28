package vault

import (
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/crypto"
	"github.com/devlancehq/vossken_core/protocol"
)

// core/protocol keeps its own copies of a few core/crypto constants, because the server
// imports protocol and must never import anything that can decrypt (protocol/doc.go). These
// tests fail as soon as a copy differs from the original.
func TestProtocolConstantsMatchCrypto(t *testing.T) {
	checks := []struct {
		name      string
		got, want int64
	}{
		{"IDSize", protocol.IDSize, crypto.IDSize},
		{"MinKDFTime", protocol.MinKDFTime, crypto.MinKDFTime},
		{"MaxKDFTime", protocol.MaxKDFTime, crypto.MaxKDFTime},
		{"MinKDFMemoryKiB", protocol.MinKDFMemoryKiB, crypto.MinKDFMemoryKiB},
		{"MaxKDFMemoryKiB", protocol.MaxKDFMemoryKiB, crypto.MaxKDFMemoryKiB},
		{"MinKDFThreads", protocol.MinKDFThreads, crypto.MinKDFThreads},
		{"MaxKDFThreads", protocol.MaxKDFThreads, crypto.MaxKDFThreads},
		{"MinKDFSaltSize", protocol.MinKDFSaltSize, crypto.MinKDFSaltSize},
		{"DefaultKDFTime", protocol.DefaultKDFTime, crypto.DefaultKDFTime},
		{"DefaultKDFMemoryKiB", protocol.DefaultKDFMemoryKiB, crypto.DefaultKDFMemoryKiB},
		{"DefaultKDFThreads", protocol.DefaultKDFThreads, crypto.DefaultKDFThreads},
		{"DefaultKDFSaltSize", protocol.DefaultKDFSaltSize, crypto.KDFSaltSize},
		{"WrappedAccountKeySize", protocol.WrappedAccountKeySize, crypto.BlobOverhead + crypto.KeySize},
		{"MinBlobSize", protocol.MinBlobSize, crypto.BlobOverhead + 1},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("protocol.%s = %d, core/crypto has %d", c.name, c.got, c.want)
		}
	}
	if protocol.KDFAlgArgon2id != crypto.KDFAlgArgon2id {
		t.Error("KDF algorithm name differs")
	}
	// The default parameters a fake prelogin answer shows are exactly what Create uses.
	p := crypto.NewKDFParams()
	d := protocol.DefaultKDF()
	if d.Alg != p.Alg || d.Time != p.Time || d.MemoryKiB != p.MemoryKiB || d.Threads != p.Threads ||
		len(p.Salt) != protocol.DefaultKDFSaltSize {
		t.Errorf("protocol.DefaultKDF() = %+v, crypto.NewKDFParams() = %+v", d, p)
	}
}

// Both limit checks agree on every edge.
func TestProtocolKDFLimitsAgree(t *testing.T) {
	salt := make([]byte, 16)
	for _, time := range []uint32{0, 2, 3, 20, 21} {
		for _, mem := range []uint32{65535, 65536, 1 << 20, 1<<20 + 1} {
			for _, thr := range []uint8{0, 1, 16, 17} {
				c := crypto.KDFParams{Alg: "argon2id", Time: time, MemoryKiB: mem, Threads: thr, Salt: salt}
				p := protocol.KDF{Alg: "argon2id", Time: time, MemoryKiB: mem, Threads: thr}
				if (c.Validate() == nil) != (p.Validate() == nil) {
					t.Errorf("limits disagree for %+v", p)
				}
			}
		}
	}
}

func FuzzProtocolValidateIDAgrees(f *testing.F) {
	f.Add("000102030405060708090a0b0c0d0e0f")
	f.Add("000102030405060708090A0B0C0D0E0F")
	f.Add(strings.Repeat("g", 32))
	f.Fuzz(func(t *testing.T, id string) {
		if (crypto.ValidateID(id) == nil) != (protocol.ValidateID(id) == nil) {
			t.Fatalf("ValidateID disagrees on %q", id)
		}
	})
}

// Random IDs from the core are valid protocol IDs.
func TestProtocolAcceptsCoreIDs(t *testing.T) {
	for range 100 {
		if protocol.ValidateID(crypto.NewID()) != nil {
			t.Fatal("core ID refused")
		}
	}
}
