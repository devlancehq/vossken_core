package credentials

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The Digital Asset Links fetch  and the sync transport  are
// the ONLY network code in the core. Every other non-test Go file must not import network
// client / server packages or dial.
var networkFiles = map[string]bool{
	"internal/credentials/assetlinks_fetch.go": true,
	"internal/sync/transport.go":               true,
}

const onlyNetworkFile = "internal/credentials/assetlinks_fetch.go or internal/sync/transport.go"

var networkImports = map[string]bool{
	"net/http": true, "net/http/httptrace": true, "net/http/cookiejar": true, "net/rpc": true,
	"net/smtp": true, "net/mail": false, "crypto/tls": true, "net/http/httputil": true,
}

var dialNames = []string{"Dial", "DialTCP", "DialUDP", "DialIP", "DialUnix", "DialTimeout", "Listen",
	"ListenTCP", "ListenUDP", "ListenPacket", "Dialer", "Resolver", "LookupHost", "LookupIP", "LookupAddr"}

func TestNoNetworkOutsideAllowedFiles(t *testing.T) {
	root := filepath.Join("..", "..") // the module root: every package, cmd/ and protocol/ included
	checked := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".")) && path != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		checked++
		if networkFiles[rel] {
			return nil
		}
		netName := ""
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			if networkImports[p] {
				t.Errorf("%s imports %s (only %s may use the network)", rel, p, onlyNetworkFile)
			}
			if p == "net" {
				netName = "net"
				if imp.Name != nil {
					netName = imp.Name.Name
				}
			}
		}
		if netName == "" {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == netName {
				for _, name := range dialNames {
					if sel.Sel.Name == name {
						t.Errorf("%s uses net.%s (only %s may use the network)", rel, name, onlyNetworkFile)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d files checked: wrong root?", checked)
	}
}
