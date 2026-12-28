package importer

import (
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/internal/vault"
)

func setLimit[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func TestLimits(t *testing.T) {
	tv := newVault(t)
	before := recordCount(t, tv.s)
	check := func(name string, path string, f Format, want error) {
		t.Helper()
		_, err := RunPreview(tv.s, req(path, f, ""))
		if want == nil {
			if vault.CodeOf(err) != CodeTooLarge {
				t.Errorf("%s: %v", name, err)
			}
			return
		}
		if err != want { //nolint:errorlint // exact sentinel
			t.Errorf("%s: want %v, got %v", name, want, err)
		}
	}

	t.Run("file size", func(t *testing.T) {
		setLimit(t, &maxFileBytes, 100)
		check("file", fixturePath(t, "chrome.csv"), FormatChrome, ErrFileTooLarge)
	})
	t.Run("entries csv", func(t *testing.T) {
		setLimit(t, &maxEntries, 2)
		check("csv", fixturePath(t, "chrome.csv"), FormatChrome, ErrTooManyEntries)
	})
	t.Run("entries json", func(t *testing.T) {
		setLimit(t, &maxEntries, 10) // 8 items + 3 folders
		check("json", fixturePath(t, "bitwarden.json"), FormatBitwarden, ErrTooManyEntries)
	})
	t.Run("columns", func(t *testing.T) {
		cols := make([]string, 257)
		for i := range cols {
			cols[i] = "c" + strconv.Itoa(i)
		}
		check("cols", writeTemp(t, "c.csv", []byte(strings.Join(cols, ",")+"\n")), FormatGeneric, ErrTooManyColumns)
	})
	t.Run("line", func(t *testing.T) {
		data := "a,b\nx," + strings.Repeat("y", 1<<20) + "\n"
		check("line", writeTemp(t, "l.csv", []byte(data)), FormatGeneric, nil)
	})
	t.Run("json depth", func(t *testing.T) {
		deep := `{"encrypted":false,"items":[],"x":` + strings.Repeat("[", 32) + strings.Repeat("]", 32) + `}`
		check("depth", writeTemp(t, "d.json", []byte(deep)), FormatBitwarden, ErrJSONTooDeep)
		ok := `{"encrypted":false,"items":[],"x":` + strings.Repeat("[", 30) + strings.Repeat("]", 30) + `}`
		if _, err := RunPreview(tv.s, req(writeTemp(t, "d.json", []byte(ok)), FormatBitwarden, "")); err != nil {
			t.Fatalf("depth 31: %v", err)
		}
	})
	t.Run("record size", func(t *testing.T) {
		data := "name,notes\nMock," + strings.Repeat("n", 300<<10) + "\n"
		check("record", writeTemp(t, "r.csv", []byte(data)), FormatGeneric, nil)
	})
	t.Run("private key size", func(t *testing.T) {
		key := strings.Repeat("k", 70<<10)
		doc := `{"encrypted":false,"items":[{"type":5,"name":"k","sshKey":{"privateKey":"` + key + `"}}]}`
		check("key", writeTemp(t, "k.json", []byte(doc)), FormatBitwarden, nil)
	})
	if recordCount(t, tv.s) != before {
		t.Fatal("a refused file wrote something")
	}
}

func TestChangedFile(t *testing.T) {
	tv := newVault(t)
	path := fixturePath(t, "chrome.csv")
	r := req(path, FormatChrome, "")
	pv := mustPreview(t, tv.s, r)
	before := recordCount(t, tv.s)
	if err := os.WriteFile(path, append(readFixture(t, "chrome.csv"), []byte("X,https://x.example.com,x,y,\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := RunCommit(tv.s, r, pv.FileSHA256)
	wantErr(t, err, ErrChanged)
	wantCode(t, err, CodeChanged)
	_, err = RunCommit(tv.s, r, "zz")
	wantErr(t, err, ErrBadOptions)
	if recordCount(t, tv.s) != before {
		t.Fatal("changed file wrote something")
	}
}

func TestLockedVault(t *testing.T) {
	tv := newVault(t)
	path := fixturePath(t, "chrome.csv")
	pv := mustPreview(t, tv.s, req(path, FormatChrome, ""))
	tv.s.Lock()
	_, err := RunPreview(tv.s, req(path, FormatChrome, ""))
	wantErr(t, err, vault.ErrLocked)
	_, err = RunCommit(tv.s, req(path, FormatChrome, ""), pv.FileSHA256)
	wantErr(t, err, vault.ErrLocked)
}

// A lock while the import runs cancels it: nothing is written.
func TestLockDuringImport(t *testing.T) {
	tv := newVault(t)
	before := recordCount(t, tv.s)
	path := fixturePath(t, "bitwarden.json")
	r := req(path, FormatBitwarden, "")
	pv := mustPreview(t, tv.s, r)
	beforeWrite = func() { tv.s.Lock() }
	t.Cleanup(func() { beforeWrite = nil })
	_, err := RunCommit(tv.s, r, pv.FileSHA256)
	wantErr(t, err, vault.ErrLocked)
	beforeWrite = nil
	tv.unlockAgain(t)
	if recordCount(t, tv.s) != before {
		t.Fatal("cancelled import wrote something")
	}
}

func TestFileDescriptorSource(t *testing.T) {
	tv := newVault(t)
	f, err := os.Open(fixturePath(t, "apple.csv"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(7, 0); err != nil { // the caller's offset must not matter or move
		t.Fatal(err)
	}
	src, err := ParseSource("fd:" + strconv.Itoa(int(f.Fd())))
	if err != nil {
		t.Fatal(err)
	}
	r := Request{Source: src, Format: FormatApple, Options: Options{Date: testDate}}
	pv := mustPreview(t, tv.s, r)
	if _, err := RunCommit(tv.s, r, pv.FileSHA256); err != nil {
		t.Fatal(err)
	}
	// Still open (the core closed only its dup) and at the caller's offset.
	if off, err := f.Seek(0, 1); err != nil || off != 7 {
		t.Fatalf("offset %d %v", off, err)
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal(err)
	}

	pr, pw, _ := os.Pipe()
	defer pr.Close()
	defer pw.Close()
	src, _ = ParseSource("fd:" + strconv.Itoa(int(pr.Fd())))
	_, err = RunPreview(tv.s, Request{Source: src, Format: FormatApple})
	wantErr(t, err, ErrNotRegular)
}

func TestParseSource(t *testing.T) {
	for _, bad := range []string{"", "relative/path", "fd:", "fd:-1", "fd:01", "fd:x", "/a\x00b"} {
		if _, err := ParseSource(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ParseSource("/tmp/x.csv"); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseFormat("csv"); err == nil {
		t.Fatal("unknown format accepted")
	}
	_, err := RunPreview(newVault(t).s, Request{Source: PathSource("/nonexistent/mock.csv"), Format: FormatChrome})
	wantErr(t, err, ErrUnread)
}

func TestFolderNames(t *testing.T) {
	long := strings.Repeat("é", 200) // 400 bytes
	if n := folderName(long); len(n) > maxFolderBytes || !strings.HasPrefix(long, n) {
		t.Fatalf("%d", len(n))
	}
	if folderName("  ") != "Folder" {
		t.Fatal("empty folder name")
	}
	n := uniqueName(strings.Repeat("a", 255), func(s string) bool { return len(s) == 255 && s[0] == 'a' && !strings.HasSuffix(s, ")") })
	if len(n) > 255 || !strings.HasSuffix(n, " (2)") {
		t.Fatalf("%q", n)
	}
}
