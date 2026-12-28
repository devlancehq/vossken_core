package crypto

import (
	"errors"
	"strings"
	"testing"
)

const (
	tVault  = "0123456789abcdef0123456789abcdef"
	tRecord = "fedcba9876543210fedcba9876543210"
	tDevice = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
)

func TestAADStrings(t *testing.T) {
	got, err := AccountKeyAAD(tVault)
	if err != nil || got != "vault:"+tVault+"|account-key|v1" {
		t.Fatalf("AccountKeyAAD = %q, %v", got, err)
	}
	got, err = ItemKeyAAD(tVault, tRecord)
	if err != nil || got != "vault:"+tVault+"|item-key|"+tRecord+"|v1" {
		t.Fatalf("ItemKeyAAD = %q, %v", got, err)
	}
	in := RecordAADInput{
		VaultID: tVault, RecordID: tRecord,
		VersionVector: `{"` + tDevice + `":3}`,
		Deleted:       true,
		ModifiedAt:    "2026-11-25T10:00:00.5Z",
		ModifiedBy:    tDevice,
	}
	got, err = RecordAAD(in)
	want := "vault:" + tVault + "|item|" + tRecord + `|ver:{"` + tDevice + `":3}|del:true|at:2026-11-25T10:00:00.5Z|by:` + tDevice + "|v1"
	if err != nil || got != want {
		t.Fatalf("RecordAAD =\n%q, %v\nwant\n%q", got, err, want)
	}
}

func TestAADRejectsBadInput(t *testing.T) {
	bad := "0123456789abcdef|123456789abcdef"
	if _, err := AccountKeyAAD(bad); !errors.Is(err, ErrInvalidArgument) {
		t.Error("AccountKeyAAD accepted a bad vault ID")
	}
	if _, err := ItemKeyAAD(tVault, bad); !errors.Is(err, ErrInvalidArgument) {
		t.Error("ItemKeyAAD accepted a bad record ID")
	}
	if _, err := ItemKeyAAD(bad, tRecord); !errors.Is(err, ErrInvalidArgument) {
		t.Error("ItemKeyAAD accepted a bad vault ID")
	}

	valid := RecordAADInput{
		VaultID: tVault, RecordID: tRecord, VersionVector: `{"` + tDevice + `":1}`,
		ModifiedAt: "2026-11-25T10:00:00Z", ModifiedBy: tDevice,
	}
	if _, err := RecordAAD(valid); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	tests := map[string]func(*RecordAADInput){
		"bad vault":    func(in *RecordAADInput) { in.VaultID = bad },
		"bad record":   func(in *RecordAADInput) { in.RecordID = "ABC" },
		"bad device":   func(in *RecordAADInput) { in.ModifiedBy = "" },
		"empty vv":     func(in *RecordAADInput) { in.VersionVector = "" },
		"pipe in vv":   func(in *RecordAADInput) { in.VersionVector = `{"a":1}|del:false` },
		"empty time":   func(in *RecordAADInput) { in.ModifiedAt = "" },
		"not RFC 3339": func(in *RecordAADInput) { in.ModifiedAt = "25.11.2026" },
		"pipe in time": func(in *RecordAADInput) { in.ModifiedAt = "2026-11-25T10:00:00Z|by:x" },
	}
	for name, mod := range tests {
		in := valid
		mod(&in)
		if _, err := RecordAAD(in); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: want ErrInvalidArgument, got %v", name, err)
		}
	}
}

func TestBackupAAD(t *testing.T) {
	h := make([]byte, 32)
	got, err := BackupAAD(tVault, "2026-11-25T10:00:00.5Z", h)
	if err != nil || got != "vault:"+tVault+"|backup|1|2026-11-25T10:00:00.5Z|"+strings.Repeat("00", 32)+"|v1" {
		t.Fatalf("%q %v", got, err)
	}
	for name, f := range map[string]func() error{
		"bad vault": func() error { _, err := BackupAAD("x", "2026-11-25T10:00:00Z", h); return err },
		"bad time":  func() error { _, err := BackupAAD(tVault, "2026-11-25|x", h); return err },
		"bad hash":  func() error { _, err := BackupAAD(tVault, "2026-11-25T10:00:00Z", h[:31]); return err },
	} {
		if !errors.Is(f(), ErrInvalidArgument) {
			t.Errorf("%s accepted", name)
		}
	}
}
