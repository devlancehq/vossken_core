package vault

import "github.com/devlancehq/vossken_core/protocol"

// Version vectors live in package protocol so the server and devices share one parser.

// VersionVector is protocol.VersionVector.
type VersionVector = protocol.VersionVector

// Order is protocol.Order.
type Order = protocol.Order

// The results of VersionVector.Compare.
const (
	Equal      = protocol.Equal
	Before     = protocol.Before
	After      = protocol.After
	Concurrent = protocol.Concurrent
)

// MaxVersionVectorEntries is protocol.MaxVersionVectorEntries.
const MaxVersionVectorEntries = protocol.MaxVersionVectorEntries

// Errors of ParseVersionVector / Bump / Merge (the same values, so errors.Is works).
var (
	ErrInvalidVersionVector = protocol.ErrInvalidVersionVector
	ErrVersionVectorLimit   = protocol.ErrVersionVectorLimit
)

// ParseVersionVector is protocol.ParseVersionVector.
func ParseVersionVector(b []byte) (VersionVector, error) { return protocol.ParseVersionVector(b) }

// Merge is protocol.Merge.
func Merge(a, b VersionVector) (VersionVector, error) { return protocol.Merge(a, b) }
