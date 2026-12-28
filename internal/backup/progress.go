package backup

import "sync/atomic"

// Phase of a running import, for a progress view.
type Phase int32

const (
	PhaseIdle     Phase = iota
	PhaseOpening        // Argon2id and opening the body
	PhaseChecking       // checking each record (Done of Total)
	PhaseWriting        // the one write transaction
)

// Progress is shared between a running import and readers on other goroutines.
// It holds counts only, never IDs or contents. A nil *Progress ignores updates.
type Progress struct {
	phase       atomic.Int32
	done, total atomic.Int64
}

func (p *Progress) set(ph Phase, done, total int) {
	if p == nil {
		return
	}
	p.total.Store(int64(total))
	p.done.Store(int64(done))
	p.phase.Store(int32(ph))
}

// Snapshot returns the phase and counts. They are read one by one, so a reader
// may briefly see a phase with the previous phase's counts.
func (p *Progress) Snapshot() (ph Phase, done, total int) {
	if p == nil {
		return PhaseIdle, 0, 0
	}
	return Phase(p.phase.Load()), int(p.done.Load()), int(p.total.Load())
}
