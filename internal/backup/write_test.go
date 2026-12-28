package backup

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

// withOps swaps the file operations for one test (tests here don't run in
// parallel). Fields left nil keep the real ones.
func withOps(t *testing.T, o fsOps) {
	t.Helper()
	orig := ops
	if o.renameNoReplace == nil {
		o.renameNoReplace = orig.renameNoReplace
	}
	if o.link == nil {
		o.link = orig.link
	}
	if o.usePlaceholder == nil {
		o.usePlaceholder = orig.usePlaceholder
	}
	if o.rename == nil {
		o.rename = orig.rename
	}
	ops = o
	t.Cleanup(func() { ops = orig })
}

func androidBelow30() bool { return true }

// linkDenied is what Android's SELinux policy does to link() for apps.
func linkDenied(oldpath, newpath string) error {
	return &os.LinkError{Op: "link", Old: oldpath, New: newpath, Err: syscall.EACCES}
}

func renameUnsupported(string, string) error { return errNoReplaceUnsupported }

func mustNotCall(t *testing.T, what string) func(string, string) error {
	return func(string, string) error { t.Errorf("%s must not be called", what); return errors.New("called") }
}

// dirEntries lists a directory (temp files included).
func dirEntries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

// Android: link() denied. The export goes through the no-replace rename,
// the file is complete and 0600, and no temp file is left.
func TestExportWithLinkDenied(t *testing.T) {
	s, sk, _ := sampleVault(t)
	withOps(t, fsOps{renameNoReplace: renameNoReplace, link: linkDenied})
	dir := t.TempDir()
	bp := filepath.Join(dir, "b.vossken-backup")
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("no no-replace rename on " + runtime.GOOS)
	}
	res, err := Export(s, bp)
	if err != nil || res.Records == 0 {
		t.Fatalf("export: %+v %v", res, err)
	}
	if names := dirEntries(t, dir); len(names) != 1 || names[0] != "b.vossken-backup" {
		t.Fatalf("directory after export: %v", names)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(bp); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	// The file is a complete, valid backup.
	if _, _, err := Restore(filepath.Join(t.TempDir(), "r.vault"), bp, pw1, sk); err != nil {
		t.Fatalf("restore of the exported file: %v", err)
	}
	// An existing file is never replaced: ErrExists, bytes unchanged, no temp left.
	before, _ := os.ReadFile(bp)
	if err := writeNew(bp, []byte("NEW CONTENT")); !errors.Is(err, ErrExists) {
		t.Fatalf("over an existing file: %v", err)
	}
	if after, _ := os.ReadFile(bp); !bytes.Equal(before, after) {
		t.Fatal("existing file was changed")
	}
	if names := dirEntries(t, dir); len(names) != 1 {
		t.Fatalf("temp file left: %v", names)
	}
}

// Neither a no-replace rename nor link() works → IO_ERROR, nothing at the
// path, temp removed — never a plain (overwriting) rename.
func TestExportNeitherWorks(t *testing.T) {
	s, _, _ := sampleVault(t)
	withOps(t, fsOps{renameNoReplace: renameUnsupported, link: linkDenied})
	dir := t.TempDir()
	bp := filepath.Join(dir, "b.vossken-backup")
	_, err := Export(s, bp)
	if vault.CodeOf(err) != vault.CodeIOError {
		t.Fatalf("want IO_ERROR, got %v", err)
	}
	if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), ".tmp") {
		t.Fatalf("error message leaks a path: %q", err)
	}
	if names := dirEntries(t, dir); len(names) != 0 {
		t.Fatalf("left behind: %v", names)
	}
}

func TestWriteNewPaths(t *testing.T) {
	ioFail := func(oldpath, newpath string) error {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.EIO}
	}
	cases := map[string]struct {
		ops      func(t *testing.T) fsOps
		existing bool
		want     error // nil = success
		wantCode vault.Code
	}{
		"rename unsupported → link fallback": {
			ops: func(*testing.T) fsOps { return fsOps{renameNoReplace: renameUnsupported, link: os.Link} },
		},
		"rename unsupported, link, existing file": {
			ops:      func(*testing.T) fsOps { return fsOps{renameNoReplace: renameUnsupported, link: os.Link} },
			existing: true, want: ErrExists,
		},
		"rename I/O error → IO_ERROR, no link attempt": {
			ops:      func(t *testing.T) fsOps { return fsOps{renameNoReplace: ioFail, link: mustNotCall(t, "link")} },
			wantCode: vault.CodeIOError,
		},
		"link I/O error": {
			ops:      func(*testing.T) fsOps { return fsOps{renameNoReplace: renameUnsupported, link: ioFail} },
			wantCode: vault.CodeIOError,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			withOps(t, tc.ops(t))
			dir := t.TempDir()
			p := filepath.Join(dir, "out")
			if tc.existing {
				os.WriteFile(p, []byte("OLD"), 0o600)
			}
			err := writeNew(p, []byte("DATA"))
			switch {
			case tc.want != nil:
				if !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
			case tc.wantCode != "":
				if vault.CodeOf(err) != tc.wantCode {
					t.Fatalf("got %v, want %s", err, tc.wantCode)
				}
			case err != nil:
				t.Fatal(err)
			}
			got, _ := os.ReadFile(p)
			wantFiles := 0
			switch {
			case tc.existing:
				wantFiles = 1
				if string(got) != "OLD" {
					t.Fatalf("existing file changed to %q", got)
				}
			case err == nil:
				wantFiles = 1
				if string(got) != "DATA" {
					t.Fatalf("content %q", got)
				}
			}
			if names := dirEntries(t, dir); len(names) != wantFiles {
				t.Fatalf("directory: %v (temp file must be gone)", names)
			}
		})
	}
}

// The real no-replace rename of this platform refuses an existing target.
func TestRenameNoReplaceRefusesExisting(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(a, []byte("A"), 0o600)
	os.WriteFile(b, []byte("B"), 0o600)
	err := renameNoReplace(a, b)
	if errors.Is(err, errNoReplaceUnsupported) {
		t.Skipf("no no-replace rename on %s / this filesystem", runtime.GOOS)
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("got %v, want ErrExist", err)
	}
	if got, _ := os.ReadFile(b); string(got) != "B" {
		t.Fatal("target replaced")
	}
	if err := renameNoReplace(a, filepath.Join(dir, "c")); err != nil {
		t.Fatalf("rename to a new name: %v", err)
	}
}

func TestSDKAtLeast(t *testing.T) {
	for prop, want := range map[string]bool{
		"30": true, "35": true, "29": false, "24": false, "": false, "abc": false,
		" 30": false, "30\n": false, "-31": false, "99999": false, "3O": false,
	} {
		if got := sdkAtLeast(prop, minAndroidSDKForRenameat2); got != want {
			t.Errorf("sdkAtLeast(%q) = %v", prop, got)
		}
	}
}

// ---------------------------------------------------------------------------
// Android below API 30: placeholder + rename (link() denied, no renameat2).

func belowAPI30(t *testing.T, rename func(string, string) error) {
	withOps(t, fsOps{renameNoReplace: mustNotCall(t, "renameat2"), link: mustNotCall(t, "link"),
		usePlaceholder: androidBelow30, rename: rename})
}

func TestExportBelowAPI30(t *testing.T) {
	s, sk, _ := sampleVault(t)
	belowAPI30(t, nil)
	dir := t.TempDir()
	bp := filepath.Join(dir, "b.vossken-backup")
	if _, err := Export(s, bp); err != nil {
		t.Fatal(err)
	}
	if names := dirEntries(t, dir); len(names) != 1 || names[0] != "b.vossken-backup" {
		t.Fatalf("directory: %v", names)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(bp); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", fi.Mode().Perm())
		}
	}
	if _, _, err := Restore(filepath.Join(t.TempDir(), "r.vault"), bp, pw1, sk); err != nil {
		t.Fatalf("restore: %v", err)
	}
}

func TestPlaceholderRename(t *testing.T) {
	ioFail := func(oldpath, newpath string) error {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: syscall.EIO}
	}
	t.Run("existing file → IO_ERROR, never replaced", func(t *testing.T) {
		belowAPI30(t, mustNotCall(t, "rename"))
		dir := t.TempDir()
		p := filepath.Join(dir, "out")
		os.WriteFile(p, []byte("OLD"), 0o600)
		if err := writeNew(p, []byte("DATA")); vault.CodeOf(err) != vault.CodeIOError {
			t.Fatalf("got %v, want IO_ERROR", err)
		}
		if got, _ := os.ReadFile(p); string(got) != "OLD" {
			t.Fatalf("existing file changed: %q", got)
		}
		if names := dirEntries(t, dir); len(names) != 1 {
			t.Fatalf("temp left: %v", names)
		}
	})
	t.Run("rename fails → IO_ERROR, placeholder and temp removed", func(t *testing.T) {
		belowAPI30(t, ioFail)
		dir := t.TempDir()
		err := writeNew(filepath.Join(dir, "out"), []byte("DATA"))
		if vault.CodeOf(err) != vault.CodeIOError {
			t.Fatalf("got %v", err)
		}
		if names := dirEntries(t, dir); len(names) != 0 {
			t.Fatalf("left behind: %v", names)
		}
	})
	t.Run("race: placeholder replaced, rename fails → the other file is kept", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "out")
		belowAPI30(t, func(oldpath, newpath string) error {
			os.Remove(newpath)
			os.WriteFile(newpath, []byte("THEIRS"), 0o600) // same-UID process swaps the placeholder
			return ioFail(oldpath, newpath)
		})
		if err := writeNew(p, []byte("DATA")); vault.CodeOf(err) != vault.CodeIOError {
			t.Fatalf("got %v", err)
		}
		if got, _ := os.ReadFile(p); string(got) != "THEIRS" {
			t.Fatalf("other process's file removed or changed: %q", got)
		}
	})
	t.Run("placeholder is created 0600 and empty before the rename", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "out")
		belowAPI30(t, func(oldpath, newpath string) error {
			fi, err := os.Lstat(newpath)
			if err != nil || fi.Size() != 0 || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
				t.Errorf("placeholder: %v %v", fi, err)
			}
			return os.Rename(oldpath, newpath)
		})
		if err := writeNew(p, []byte("DATA")); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(p); string(got) != "DATA" {
			t.Fatalf("content %q", got)
		}
	})
}

// Off Android (and on Android 30+) the placeholder path is never taken.
func TestNoPlaceholderOffAndroid(t *testing.T) {
	if runtime.GOOS != "android" && usePlaceholder() {
		t.Fatal("placeholder path enabled outside Android")
	}
}
