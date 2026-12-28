package backup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadInfo(t *testing.T) {
	s, _, _ := sampleVault(t)
	p := export(t, s)
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	info, err := ReadInfo(p, s.Vault().Header().VaultID)
	if err != nil {
		t.Fatal(err)
	}
	if !info.SameVaultID || info.Bytes != fi.Size() {
		t.Fatalf("got %+v", info)
	}
	if _, err := time.Parse(time.RFC3339Nano, info.ExportedAt); err != nil {
		t.Fatalf("exportedAt %q", info.ExportedAt)
	}
	other, _, _ := newStore(t, pw2)
	if info, _ := ReadInfo(p, other.Vault().Header().VaultID); info.SameVaultID {
		t.Fatal("another vault's ID must not match")
	}
	if info, _ := ReadInfo(p, ""); info.SameVaultID {
		t.Fatal("no vault ID never matches")
	}

	// Outer checks as in restore / import; nothing about the sealed body.
	junk := filepath.Join(t.TempDir(), "junk")
	if err := os.WriteFile(junk, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInfo(junk, ""); !errors.Is(err, ErrNotBackup) {
		t.Fatalf("junk: %v", err)
	}
	if _, err := ReadInfo(filepath.Join(t.TempDir(), "missing"), ""); err == nil {
		t.Fatal("missing file")
	}
}

func TestImportProgress(t *testing.T) {
	src, srcSK, _ := sampleVault(t)
	f := export(t, src)
	recs, _, _ := src.All()
	dst, _, _ := newStore(t, pw2)

	var nilProg *Progress
	if ph, _, _ := nilProg.Snapshot(); ph != PhaseIdle {
		t.Fatal("nil progress is idle")
	}
	prog := &Progress{}
	if _, err := ImportWithProgress(dst, f, pw1, srcSK, Merge, prog); err != nil {
		t.Fatal(err)
	}
	ph, done, total := prog.Snapshot()
	if ph != PhaseWriting || total != len(recs) || done != total {
		t.Fatalf("after import: phase %d, %d of %d (want writing, %d of %d)", ph, done, total, len(recs), len(recs))
	}

	// Wrong credentials: it stops while opening, before any record count.
	prog = &Progress{}
	if _, err := ImportWithProgress(dst, f, pw2, srcSK, Merge, prog); err == nil {
		t.Fatal("wrong password must fail")
	}
	if ph, _, total := prog.Snapshot(); ph != PhaseOpening || total != 0 {
		t.Fatalf("wrong password: phase %d total %d", ph, total)
	}
}
