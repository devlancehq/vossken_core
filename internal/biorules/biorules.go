// Package biorules holds the biometric-unlock rules for the native credential
// provider sheets: the master password is required after a restart, every 14
// days, after a lockout, and when the biometrics changed. It uses the same file
// (biometric.json) and thresholds as the app; anything unreadable means the
// master password is required.
package biorules

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const (
	format           = 1
	maxBytes         = 1024
	passwordInterval = 14 * 24 * 60 * 60 * 1000 // ms
	bootTolerance    = 60 * 1000                // ms
)

// State is biometric.json.
type State struct {
	Format           int   `json:"format"`
	PasswordUnlockMs int64 `json:"passwordUnlockMs"`
	BootMs           int64 `json:"bootMs"`
	Lockout          bool  `json:"lockout"`
	Changed          bool  `json:"changed"`
}

// Gate results (reasons match the app's BiometricReason names).
const (
	GateOff      = "off"
	GateReady    = "ready"
	GatePassword = "password"

	ReasonChanged      = "changed"
	ReasonUnknown      = "unknown"
	ReasonLockout      = "lockout"
	ReasonRestart      = "restart"
	ReasonFourteenDays = "fourteenDays"
)

// Read parses the file strictly; nil means missing or unreadable.
func Read(path string) *State {
	f, err := os.Open(path) //nolint:gosec // G304: the app's own file next to settings.json
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	b := make([]byte, maxBytes+1)
	n, _ := f.Read(b)
	if n == 0 || n > maxBytes {
		return nil
	}
	var s State
	dec := json.NewDecoder(bytes.NewReader(b[:n]))
	dec.DisallowUnknownFields()
	var keys map[string]json.RawMessage
	if json.Unmarshal(b[:n], &keys) != nil || len(keys) != 5 {
		return nil
	}
	for _, k := range []string{"passwordUnlockMs", "bootMs"} {
		var i int64
		if json.Unmarshal(keys[k], &i) != nil {
			return nil // also refuses 1.5 and "1": the app's parser wants an int
		}
	}
	if dec.Decode(&s) != nil || dec.More() || s.Format != format {
		return nil
	}
	return &s
}

// Gate decides whether biometrics may unlock now. bootMs < 0 means unknown boot time.
func Gate(path string, enabled, available bool, bootMs, nowMs int64) (gate, reason string) {
	s := Read(path)
	switch {
	case s != nil && s.Changed:
		return GatePassword, ReasonChanged
	case !enabled || !available:
		return GateOff, ""
	case s == nil:
		return GatePassword, ReasonUnknown
	case s.Lockout:
		return GatePassword, ReasonLockout
	case bootMs < 0 || abs(bootMs-s.BootMs) > bootTolerance:
		return GatePassword, ReasonRestart
	}
	since := nowMs - s.PasswordUnlockMs
	if since > passwordInterval || since < -bootTolerance {
		return GatePassword, ReasonFourteenDays
	}
	return GateReady, ""
}

func abs(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func fresh(bootMs, nowMs int64) State {
	if bootMs < 0 {
		bootMs = 0 // never matches, so the next unlock asks for the password
	}
	return State{Format: format, PasswordUnlockMs: nowMs, BootMs: bootMs}
}

// PasswordUnlock records a master-password unlock: restarts the 14 days and clears
// a lockout. Writes nothing when biometrics are off and there is no file.
func PasswordUnlock(path string, enabled bool, bootMs, nowMs int64) error {
	if !enabled && Read(path) == nil {
		return nil
	}
	return write(path, fresh(bootMs, nowMs))
}

// Lockout records a system lockout; the password is needed until the next password unlock.
func Lockout(path string) error {
	s := Read(path)
	if s == nil {
		return nil
	}
	s.Lockout = true
	return write(path, *s)
}

// Changed records that the biometrics changed (the caller already deleted the key).
func Changed(path string, bootMs, nowMs int64) error {
	s := Read(path)
	if s == nil {
		f := fresh(bootMs, nowMs)
		s = &f
	}
	s.Changed = true
	return write(path, *s)
}

func write(path string, s State) (err error) {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".biometric-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.Remove(tmp.Name()))
		}
	}()
	if _, err = tmp.Write(b); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
