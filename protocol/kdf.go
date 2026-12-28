package protocol

import "errors"

// KDF is the Argon2id parameter set in the header and the prelogin answer, e.g.
// {"alg":"argon2id","memoryKiB":65536,"threads":4,"time":3}. The salt travels separately.
type KDF struct {
	Alg       string `json:"alg"`
	MemoryKiB uint32 `json:"memoryKiB"`
	Threads   uint8  `json:"threads"`
	Time      uint32 `json:"time"`
}

// KDF limits (copied from internal/crypto). The server refuses a header outside
// them, so it never stores a vault nobody could join.
const (
	KDFAlgArgon2id  = "argon2id"
	MinKDFTime      = 3
	MaxKDFTime      = 20
	MinKDFMemoryKiB = 64 * 1024
	MaxKDFMemoryKiB = 1024 * 1024
	MinKDFThreads   = 1
	MaxKDFThreads   = 16
	MinKDFSaltSize  = 16
	MaxKDFSaltSize  = 64 // wire limit only; vaults use 16 bytes
)

// Default parameters for new vaults (copied from internal/crypto). The server
// answers a prelogin for an unknown vault with these.
const (
	DefaultKDFTime      = 3
	DefaultKDFMemoryKiB = 64 * 1024
	DefaultKDFThreads   = 4
	DefaultKDFSaltSize  = 16
)

// ErrKDFRange: KDF parameters outside the allowed range.
var ErrKDFRange = errors.New("protocol: KDF parameters outside the allowed range")

func DefaultKDF() KDF {
	return KDF{Alg: KDFAlgArgon2id, MemoryKiB: DefaultKDFMemoryKiB, Threads: DefaultKDFThreads, Time: DefaultKDFTime}
}

// Validate checks k against the KDF limits.
func (k KDF) Validate() error {
	switch {
	case k.Alg != KDFAlgArgon2id,
		k.Time < MinKDFTime, k.Time > MaxKDFTime,
		k.MemoryKiB < MinKDFMemoryKiB, k.MemoryKiB > MaxKDFMemoryKiB,
		k.Threads < MinKDFThreads, k.Threads > MaxKDFThreads:
		return ErrKDFRange
	}
	return nil
}

func validSaltLen(n int) bool { return n >= MinKDFSaltSize && n <= MaxKDFSaltSize }
