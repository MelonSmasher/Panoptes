package db_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// keeps finds what keeps one of the pool's connections: whoever acquires one, and locks that outlast a transaction.
var keeps = regexp.MustCompile(`\.Acquire(Func|AllIdle)?\(|pg_(try_)?advisory_lock(_shared)?\(`)

// See Own: only this package may keep a connection. Roles that did it themselves once blocked the server for good.
func TestNobodyElseKeepsAConnection(t *testing.T) {
	t.Parallel()
	here := map[string]bool{"internal/db/own.go": false, "internal/db/migrate.go": false, "internal/db/dbtest/dbtest.go": false}
	for _, dir := range []string{"internal", "cmd"} {
		if err := filepath.WalkDir(filepath.Join("../..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			code, err := os.ReadFile(path) //nolint:gosec // it's our own source
			if err != nil {
				return err
			}
			name := filepath.ToSlash(strings.TrimPrefix(path, filepath.FromSlash("../../")))
			for i, line := range strings.Split(string(code), "\n") {
				line, _, _ = strings.Cut(line, "//")
				if !keeps.MatchString(line) {
					continue
				}
				if _, ok := here[name]; ok {
					here[name] = true
				} else {
					t.Errorf("%s:%d keeps one of the pool's connections. Use db.TryLock, db.Alone or db.Own: %s", name, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	for name, found := range here {
		if !found {
			t.Errorf("%s doesn't keep any, so it needs no exception. Or this test finds nothing", name)
		}
	}
}
