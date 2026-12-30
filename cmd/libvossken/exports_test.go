package main

import (
	"bufio"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// wantExports is the number of release exports (ABI 1).
// Bump it only together with exports.txt and docs/c-api.md.
const wantExports = 72

// TestExportList pins the release exports: the //export functions of the
// release build (no vossken_selftest) must be exactly exports.txt, and
// there must be wantExports of them. scripts/check-apple-libs.sh checks the
// built Apple libraries against the same file.
func TestExportList(t *testing.T) {
	f, err := os.Open("exports.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var want []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" && !strings.HasPrefix(line, "#") {
			want = append(want, line)
		}
	}
	if !slices.IsSorted(want) || len(want) != wantExports {
		t.Fatalf("exports.txt: %d entries (want %d), sorted %v", len(want), wantExports, slices.IsSorted(want))
	}

	out, err := exec.Command("go", "list", "-tags", "sqlite_omit_load_extension",
		"-f", "{{range .CgoFiles}}{{.}} {{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var got []string
	for _, name := range strings.Fields(string(out)) {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(src), "\n") {
			if fn, ok := strings.CutPrefix(line, "//export "); ok {
				got = append(got, strings.TrimSpace(fn))
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("release exports differ from exports.txt:\n got  %v\n want %v", got, want)
	}
}
