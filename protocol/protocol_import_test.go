package protocol

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The server imports this package, so it must never pull in code that can decrypt
// (core/crypto, core/vault, …), open files, or use the network (doc.go). Only the standard
// library, minus these packages, is allowed — in tests too.
var forbiddenImports = map[string]bool{
	"net": true, "net/http": true, "net/http/httptest": true, "net/rpc": true, "net/smtp": true,
	"crypto/tls": true, "os/exec": true, "syscall": true, "unsafe": true, "database/sql": true,
	"crypto/cipher": true, "crypto/aes": true, "golang.org/x/crypto": true,
}

func TestImportsStdlibOnly(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no files: %v", err)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first, _, _ := strings.Cut(p, "/")
			testOnly := strings.HasSuffix(name, "_test.go") && (p == "os" || p == "path/filepath" ||
				strings.HasPrefix(p, "go/"))
			switch {
			case testOnly:
			case strings.Contains(first, "."):
				t.Errorf("%s imports %s: protocol may use the standard library only", name, p)
			case forbiddenImports[p], p == "os":
				t.Errorf("%s imports %s: not allowed in protocol", name, p)
			}
		}
	}
	// The test itself must not be fooled by a missing directory.
	if _, err := os.Stat("protocol_import_test.go"); err != nil {
		t.Fatal(err)
	}
}
