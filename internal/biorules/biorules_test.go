package biorules

import (
	"os"
	"path/filepath"
	"testing"
)

const day = 24 * 60 * 60 * 1000

// Same cases as the app's biometric_repository_local_test.dart.
func TestGate(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "biometric.json")
	now, boot := int64(1_800_000_000_000), int64(1_799_000_000_000)

	if g, _ := Gate(p, false, true, boot, now); g != GateOff {
		t.Fatal("off")
	}
	if g, r := Gate(p, true, true, boot, now); g != GatePassword || r != ReasonUnknown {
		t.Fatal("missing file")
	}
	if err := PasswordUnlock(p, true, boot, now); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		boot, now int64
		gate, why string
	}{
		{boot, now, GateReady, ""},
		{boot + 59_000, now, GateReady, ""},
		{boot + 61_000, now, GatePassword, ReasonRestart},
		{-1, now, GatePassword, ReasonRestart},
		{boot, now + 14*day, GateReady, ""},
		{boot, now + 14*day + 1, GatePassword, ReasonFourteenDays},
		{boot, now - 61_000, GatePassword, ReasonFourteenDays},
	}
	for i, c := range cases {
		if g, r := Gate(p, true, true, c.boot, c.now); g != c.gate || r != c.why {
			t.Errorf("case %d: %s %s", i, g, r)
		}
	}
	if err := Lockout(p); err != nil {
		t.Fatal(err)
	}
	if _, r := Gate(p, true, true, boot, now); r != ReasonLockout {
		t.Fatal("lockout")
	}
	_ = PasswordUnlock(p, true, boot, now)
	if g, _ := Gate(p, true, true, boot, now); g != GateReady {
		t.Fatal("password unlock clears lockout")
	}
	_ = Changed(p, boot, now)
	if g, r := Gate(p, false, true, boot, now); g != GatePassword || r != ReasonChanged {
		t.Fatal("changed wins even when off")
	}
	for _, bad := range []string{`{}`, `{"format":2,"passwordUnlockMs":1,"bootMs":1,"lockout":false,"changed":false}`,
		`{"format":1,"passwordUnlockMs":1.5,"bootMs":1,"lockout":false,"changed":false}`,
		`{"format":1,"passwordUnlockMs":1,"bootMs":1,"lockout":false,"changed":false,"x":1}`, `nope`} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if Read(p) != nil {
			t.Errorf("%s parsed", bad)
		}
	}
	// The app's own output parses.
	_ = os.WriteFile(p, []byte(`{"format":1,"passwordUnlockMs":5,"bootMs":7,"lockout":false,"changed":true}`), 0o600)
	if s := Read(p); s == nil || !s.Changed || s.BootMs != 7 {
		t.Fatalf("%+v", s)
	}
	// Off + no file → nothing written.
	q := filepath.Join(dir, "none.json")
	_ = PasswordUnlock(q, false, boot, now)
	if _, err := os.Stat(q); !os.IsNotExist(err) {
		t.Fatal("written while off")
	}
}
