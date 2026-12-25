package dial

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// Nothing in a worker connects to anything but through this package, which keeps to the job's targets and
// their hop limit. This looks at the programs that make up a worker for whatever else opens a socket: in the
// package net, in net/http, which has a client of its own, and in the kernel's calls. The browser only
// talks to the worker, over Unix sockets, and to its own proxy, and its container has no network.
func TestNothingElseConnects(t *testing.T) {
	t.Parallel()
	opens := map[string]map[string]bool{
		"net":      {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "Dialer": true, "ListenUDP": true, "ListenPacket": true, "ListenIP": true, "ListenMulticastUDP": true, "Resolver": true},
		"net/http": {"Get": true, "Head": true, "Post": true, "PostForm": true, "DefaultClient": true, "DefaultTransport": true},
		"syscall":  {"Socket": true, "Connect": true}, "golang.org/x/sys/unix": {"Socket": true, "Connect": true, "Sendto": true},
	}
	files := 0
	for _, dir := range []string{"..", "../../screenshot", "../../../cmd/panoptes-worker"} {
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || path == "../dial" || path == "../../screenshot/browser") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			set := token.NewFileSet()
			f, err := parser.ParseFile(set, path, nil, 0)
			if err != nil {
				return err
			}
			files++
			names := map[string]string{} // what the file calls these packages
			for _, i := range f.Imports {
				if from := strings.Trim(i.Path.Value, `"`); opens[from] != nil {
					names[from[strings.LastIndex(from, "/")+1:]] = from
					if i.Name != nil {
						names[i.Name.Name] = from
					}
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok {
					if x, ok := s.X.(*ast.Ident); ok && opens[names[x.Name]][s.Sel.Name] {
						t.Errorf("%s uses %s.%s, which connects past the package dial", set.Position(s.Pos()), names[x.Name], s.Sel.Name)
					}
				}
				return true
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if files < 20 {
		t.Errorf("it only looked at %d files", files)
	}
}
