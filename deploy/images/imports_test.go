package images_test

import (
	"go/build"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Each build only sees what its own list lets through, and a program can also take files along from other folders, such as the
// scripts that the api hands out. A list that's too short only shows once somebody builds that image.
func TestEachBuildSeesWhatItsProgramsImport(t *testing.T) {
	t.Parallel()
	const top = "../.."
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(top, name)) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	command, source := regexp.MustCompile(`\bgo (?:build|test) .+`), regexp.MustCompile(`\./[\w/$-]+`)
	tagged := regexp.MustCompile(`-tags (\S+)`)
	fromTools, lists := 0, 0
	// check says what's missing on a list for the commands of a Dockerfile that build something under one of the folders.
	check := func(list string, seen, commands []string, under string) {
		t.Helper()
		lists++
		built := 0
		for _, line := range commands {
			var tags []string
			if m := tagged.FindStringSubmatch(line); m != nil {
				tags = strings.Split(m[1], ",")
			}
			for _, dir := range source.FindAllString(line, -1) {
				dirs := []string{strings.TrimPrefix(dir, "./")}
				if !strings.HasPrefix(dirs[0], under) {
					continue
				}
				if dirs[0] == "cmd/$CMD" { // any of them
					found, err := filepath.Glob(filepath.Join(top, "cmd/*/main.go"))
					if err != nil || len(found) == 0 {
						t.Fatalf("found the programs %q, %v", found, err)
					}
					dirs = nil
					for _, main := range found {
						dirs = append(dirs, "cmd/"+filepath.Base(filepath.Dir(main)))
					}
				}
				for _, dir := range dirs {
					built++
					for _, needed := range ownImports(t, top, dir, strings.Contains(line, "go test"), tags) {
						if strings.HasPrefix(needed, "tools/") {
							fromTools++
						}
						if !slices.ContainsFunc(seen, func(s string) bool { return needed == s || strings.HasPrefix(needed, s+"/") }) {
							t.Errorf("%s needs %s, and %s keeps that out", dir, needed, list)
						}
					}
				}
			}
		}
		if built == 0 || len(seen) == 0 {
			t.Errorf("this test can't read %s any more, or what's built with it", list)
		}
	}
	for _, root := range []string{"deploy", "e2e"} {
		if err := filepath.WalkDir(filepath.Join(top, root), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.Name() != "Dockerfile.dockerignore" {
				return err
			}
			list, err := filepath.Rel(top, path)
			if err != nil {
				return err
			}
			var seen []string
			for _, m := range regexp.MustCompile(`(?m)^!(.+)$`).FindAllStringSubmatch(read(list), -1) {
				seen = append(seen, m[1])
			}
			check(list, seen, command.FindAllString(read(strings.TrimSuffix(list, ".dockerignore")), -1), "")
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The upgrade test builds the new end-to-end tests beside an old version, from an archive with a list of its own.
	const upgrade = "e2e/lifecycle/upgrade.sh"
	packed := regexp.MustCompile(`archive "\$new" (.+?) \|`).FindStringSubmatch(read(upgrade))
	if packed == nil {
		t.Fatalf("this test can't read %s any more", upgrade)
	}
	check(upgrade, strings.Fields(packed[1]), command.FindAllString(read("e2e/Dockerfile"), -1), "e2e")
	if lists < 6 || fromTools < 2 {
		t.Errorf("only %d lists, and %d imports from tools, so this test misses some", lists, fromTools)
	}
}

// ownImports are the folders of this repository that a package needs, itself included, as in go list -deps.
func ownImports(t *testing.T, top, dir string, tests bool, tags []string) []string {
	t.Helper()
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled, ctx.BuildTags = "linux", "amd64", false, tags
	seen := map[string]bool{}
	var follow func(dir string, tests bool)
	follow = func(dir string, tests bool) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		p, err := ctx.ImportDir(filepath.Join(top, dir), 0)
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		imports := p.Imports
		if tests {
			imports = slices.Concat(imports, p.TestImports, p.XTestImports)
		}
		for _, name := range imports {
			if own, ok := strings.CutPrefix(name, "github.com/melonsmasher/panoptes/"); ok {
				follow(own, false)
			}
		}
	}
	follow(dir, tests)
	return slices.Sorted(maps.Keys(seen))
}
