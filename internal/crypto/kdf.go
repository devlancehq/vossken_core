package crypto

import (
	"fmt"
	"runtime/debug"

	"golang.org/x/crypto/argon2"
)

// KDFAlgArgon2id is the only password KDF Vossken accepts.
const KDFAlgArgon2id = "argon2id"

// Argon2id defaults for new vaults.
const (
	DefaultKDFTime      = 3
	DefaultKDFMemoryKiB = 64 * 1024 // 64 MiB
	DefaultKDFThreads   = 4
	KDFSaltSize         = 16
	KDFKeySize          = 32
)

// KDF limits, checked before every Argon2id run. The parameters come from files
// that may have been modified: values too low make password guessing cheap, values
// too high let an attacker exhaust memory. Minimums must never be lowered; the
// maximums are provisional.
const (
	MinKDFTime      = 3
	MaxKDFTime      = 20
	MinKDFMemoryKiB = 64 * 1024
	MaxKDFMemoryKiB = 1024 * 1024 // 1 GiB
	MinKDFThreads   = 1
	MaxKDFThreads   = 16
	MinKDFSaltSize  = 16
)

// KDFParams are a vault's Argon2id parameters.
type KDFParams struct {
	Alg       string
	Time      uint32
	MemoryKiB uint32
	Threads   uint8
	Salt      []byte
}

// NewKDFParams returns the default parameters with a fresh random salt.
func NewKDFParams() KDFParams {
	return KDFParams{
		Alg:       KDFAlgArgon2id,
		Time:      DefaultKDFTime,
		MemoryKiB: DefaultKDFMemoryKiB,
		Threads:   DefaultKDFThreads,
		Salt:      RandomBytes(KDFSaltSize),
	}
}

var errKDFRange = fmt.Errorf("%w: KDF parameters outside the allowed range", ErrInvalidArgument)

func (p KDFParams) Validate() error {
	switch {
	case p.Alg != KDFAlgArgon2id,
		p.Time < MinKDFTime, p.Time > MaxKDFTime,
		p.MemoryKiB < MinKDFMemoryKiB, p.MemoryKiB > MaxKDFMemoryKiB,
		p.Threads < MinKDFThreads, p.Threads > MaxKDFThreads,
		len(p.Salt) < MinKDFSaltSize:
		return errKDFRange
	}
	return nil
}

// DerivePasswordKey runs Argon2id after checking the limits. It is slow on
// purpose (about a second, 64 MiB), so never call it on a UI thread. The caller
// should Wipe the password and the result.
//
// The work memory goes back to the system before it returns. Otherwise a second
// run in the same process can take another 64 MiB, which is more than an iOS
// AutoFill extension may use.
func DerivePasswordKey(password []byte, p KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	key := argon2idRaw(password, p.Salt, p.Time, p.MemoryKiB, p.Threads)
	debug.FreeOSMemory()
	return key, nil
}

// argon2idRaw skips the limit checks so the reference vectors (which use smaller
// parameters) can test the exact call.
func argon2idRaw(password, salt []byte, time, memoryKiB uint32, threads uint8) []byte {
	return argon2.IDKey(password, salt, time, memoryKiB, threads, KDFKeySize)
}
