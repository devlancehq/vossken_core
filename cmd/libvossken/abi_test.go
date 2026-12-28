package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestCABI builds the library as a C archive (with the self-test exports)
// and runs testdata/abi_test.c against it: the vault, item, folder, backup and
// import exports, called from C. Sync, credential-provider and biometric exports
// are tested from Go.
func TestCABI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the C archive")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	lib := filepath.Join(dir, "libvossken.a")
	build := exec.Command("go", "build", "-buildmode=c-archive",
		"-tags", "sqlite_omit_load_extension vossken_selftest", "-ldflags", "-X main.version=9.8.7-beta.6", "-o", lib, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	bin := filepath.Join(dir, "abitest")
	args := []string{"-Wall", "-Werror", "-I", dir, "-o", bin, "testdata/abi_test.c", lib, "-lpthread"}
	switch runtime.GOOS {
	case "darwin":
		args = append(args, "-framework", "CoreFoundation", "-framework", "Security")
	case "linux":
		args = append(args, "-ldl", "-lm")
	}
	if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	work := filepath.Join(dir, "work")
	os.Mkdir(work, 0o700)
	out, err := exec.Command(bin, work).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ABI SELFTEST OK") {
		t.Fatalf("abitest: %v\n%s", err, out)
	}
}
