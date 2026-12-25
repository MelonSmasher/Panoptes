// Command everytest finds the tests that no tier runs. A test can be missed without anybody
// noticing: one with an ordinary name in a file for integration tests did nothing for weeks.
//
//	go run ./tools/verify/everytest [-list file] [directory]
//
// It goes by the rules that the tiers go by (tools/verify/tiers.json), and by nothing that ran. What
// skips itself is for `promote` to find, in what the tiers report. Both know the list of tests
// that the trains leave out, with a reason for each.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// tiers is tools/verify/tiers.json.
type tiers struct{ Build, Tier1, Tier2 []string }

// flag returns the value of one of the flags of go test.
func flagOf(flags []string, name string) (string, error) {
	if i := slices.Index(flags, name); i >= 0 && i+1 < len(flags) {
		return flags[i+1], nil
	}
	return "", fmt.Errorf("the tiers have no %s", name)
}

// rules say which tests the first two tiers run.
type rules struct {
	tags              []string
	tier2, notInTier1 *regexp.Regexp
}

func readRules(root fs.FS, name string) (r rules, err error) {
	src, err := fs.ReadFile(root, name)
	if err != nil {
		return r, err
	}
	var t tiers
	if err := json.Unmarshal(src, &t); err != nil {
		return r, fmt.Errorf("%s: %w", name, err)
	}
	tags, err1 := flagOf(t.Build, "-tags")
	run, err2 := flagOf(t.Tier2, "-run")
	skip, err3 := flagOf(t.Tier1, "-skip")
	if err := errors.Join(err1, err2, err3); err != nil {
		return r, fmt.Errorf("%s: %w", name, err)
	}
	r.tags = strings.Split(tags, ",")
	if slices.Contains(t.Build, "-race") {
		r.tags = append(r.tags, "race")
	}
	if r.tier2, err = regexp.Compile(run); err != nil {
		return r, err
	}
	r.notInTier1, err = regexp.Compile(skip)
	return r, err
}

var (
	// What Vitest looks for by itself.
	webTests = regexp.MustCompile(`\.(test|spec)\.[cm]?[jt]sx?$`)
	webCode  = regexp.MustCompile(`\.[cm]?[jt]sx?$`)
	// What only a Go test runs, on a real server, with the settings in liveConfig.
	webLive = regexp.MustCompile(`\.live\.tsx$`)
	// A test somewhere else, and one that's left out or has the others left out.
	webTest = regexp.MustCompile(`(?m)^\s*(?:test|it|describe)(?:\.\w+)*\(\s*["'` + "`" + `]`)
	webSkip = regexp.MustCompile(`(?m)^\s*(?:(?:test|it|describe)\.(?:\w+\.)*(?:skip|only|todo|skipIf|runIf)|x(?:it|test|describe))\s*\(`)
)

// liveConfig is in every Go test that runs the pages' tests on a real server.
const liveConfig = "vitest.live.config.ts"

func main() {
	list := flag.String("list", "tools/verify/not-in-trains.txt", "the tests that the trains leave out, below the directory")
	flag.Parse()
	root := "."
	if flag.NArg() > 0 {
		root = flag.Arg(0)
	}
	problems, err := check(os.DirFS(root), "tools/verify/tiers.json", *list)
	if err != nil {
		fmt.Fprintln(os.Stderr, "everytest:", err)
		os.Exit(2)
	}
	for _, p := range problems {
		fmt.Println(p)
	}
	if len(problems) > 0 {
		os.Exit(1)
	}
}

// check returns what's wrong with the tests below root, sorted.
func check(root fs.FS, tiers, list string) ([]string, error) {
	r, err := readRules(root, tiers)
	if err != nil {
		return nil, err
	}
	listed, err := readList(root, list)
	if err != nil {
		return nil, err
	}
	var problems, live []string
	plays := false // whether a test runs those in live
	seen := map[string]bool{}
	err = fs.WalkDir(root, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := path.Base(name)
		if d.IsDir() {
			if name != "." && (base[0] == '.' || base[0] == '_' || base == "testdata" || base == "node_modules" || base == "dist") {
				return fs.SkipDir
			}
			return nil
		}
		switch {
		case strings.HasSuffix(base, "_test.go"):
			tests, err := goTests(root, r, name)
			if err != nil {
				return err
			}
			src, err := fs.ReadFile(root, name)
			if err != nil {
				return err
			}
			for _, t := range tests {
				plays = plays || t.runs && bytes.Contains(src, []byte(`"`+liveConfig+`"`))
				key := path.Dir(name) + " " + t.name
				seen[key] = true
				if !t.runs && listed[key] == "" {
					problems = append(problems, fmt.Sprintf("%s: no tier runs %s. %s", name, t.name, t.why))
				}
			}
		case strings.HasPrefix(name, "web/") && webCode.MatchString(base):
			src, err := fs.ReadFile(root, name)
			if err != nil {
				return err
			}
			if webLive.MatchString(base) {
				live = append(live, name)
			} else if !webTests.MatchString(base) && webTest.Match(src) {
				problems = append(problems, name+": Vitest doesn't look for tests in a file of this name; call it *.test.ts or *.test.tsx")
			}
			for _, m := range webSkip.FindAll(src, -1) {
				problems = append(problems, fmt.Sprintf("%s: %s) leaves tests out", name, strings.TrimSpace(string(m))))
			}
		}
		return nil
	})
	if !plays {
		for _, name := range live {
			problems = append(problems, name+": no Go test runs Vitest with "+liveConfig+", so nobody runs this one")
		}
	}
	for key := range listed {
		if !seen[key] {
			problems = append(problems, fmt.Sprintf("%s: there's no test %s any more", list, key))
		}
	}
	slices.Sort(problems)
	return problems, err
}

// readList reads lines of "<directory> <test> <reason>".
func readList(root fs.FS, name string) (map[string]string, error) {
	src, err := fs.ReadFile(root, name)
	if err != nil {
		return nil, err
	}
	listed := map[string]string{}
	for i, line := range strings.Split(string(src), "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			return nil, fmt.Errorf("%s:%d: want a directory, a test and a reason", name, i+1)
		}
		listed[f[0]+" "+f[1]] = strings.Join(f[2:], " ")
	}
	return listed, nil
}

type test struct {
	name string
	runs bool
	why  string // if it doesn't
}

// goTests returns the test functions of one file.
func goTests(root fs.FS, r rules, name string) ([]test, error) {
	src, err := fs.ReadFile(root, name)
	if err != nil {
		return nil, err
	}
	file, err := parser.ParseFile(token.NewFileSet(), name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	// builds says whether the file is there with these tags.
	builds := func(tags ...string) (bool, error) {
		c := build.Default
		c.GOOS, c.GOARCH, c.CgoEnabled, c.BuildTags = "linux", "amd64", true, tags
		c.OpenFile = func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(src)), nil }
		return c.MatchFile(filepath.Dir(name), filepath.Base(name))
	}
	tiers, err := builds(r.tags...)
	if err != nil {
		return nil, err
	}
	vm, err := builds("vm")
	if err != nil {
		return nil, err
	}
	e2e, err := builds("e2e")
	if err != nil {
		return nil, err
	}
	var tests []test
	for _, decl := range file.Decls {
		f, ok := decl.(*ast.FuncDecl)
		if !ok || f.Recv != nil || f.Name.Name == "TestMain" || !isTest(f.Name.Name, "Test") && !isTest(f.Name.Name, "Fuzz") {
			continue
		}
		t := test{name: f.Name.Name}
		switch {
		case tiers:
			t.runs = r.tier2.MatchString(t.name) || !r.notInTier1.MatchString(t.name)
			t.why = "Tier 1 leaves out names like this one"
		case vm:
			t.runs = strings.HasPrefix(t.name, "TestVM")
			t.why = "In a VM, only names with TestVM run"
		case e2e:
			t.runs = path.Dir(name) == "e2e"
			t.why = "The end-to-end tests are those in e2e/"
		default:
			t.why = "Its file has build tags that no tier has"
		}
		t.why += "; if that's as it should be, tools/verify/not-in-trains.txt takes it, with a reason"
		tests = append(tests, t)
	}
	return tests, nil
}

// isTest says whether a function's name makes it a test, as `go test` has it.
func isTest(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	r, _ := utf8.DecodeRuneInString(rest)
	return ok && (rest == "" || !unicode.IsLower(r))
}
