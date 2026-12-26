package images_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	action    = regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S+)(.*)$`)
	pinned    = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
	workflows = "github*.yml"
)

// Actions run with a token that can put images on the registry, so a tag that somebody else can move isn't enough. And code from
// elsewhere never runs with such a token, which is what pull_request_target would do.
func TestActionsArePinned(t *testing.T) {
	t.Parallel()
	found, err := filepath.Glob(workflows)
	if err != nil || len(found) == 0 {
		t.Fatalf("found %q, %v", found, err)
	}
	for _, name := range found {
		raw, err := os.ReadFile(name) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		all := action.FindAllStringSubmatch(string(raw), -1)
		if len(all) == 0 {
			t.Errorf("%s uses no action, or this test can't read it any more", name)
		}
		for _, a := range all {
			if !pinned.MatchString(a[1]) || !strings.Contains(a[2], "# v") {
				t.Errorf("%s: %s has to be pinned by its commit, with its version in a comment", name, a[1])
			}
		}
		if strings.Contains(string(raw), "pull_request_target") || !strings.Contains(string(raw), "\npermissions:\n  contents: read\n") {
			t.Errorf("%s gives too much away by default", name)
		}
	}
}

// Each image of the bake file is built on GitHub too.
func TestEveryImageIsPublished(t *testing.T) {
	t.Parallel()
	list := func(name, expr string) string {
		t.Helper()
		raw, err := os.ReadFile(name) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(expr).FindStringSubmatch(string(raw))
		if m == nil {
			t.Fatalf("%s doesn't list the images", name)
		}
		return strings.ReplaceAll(m[1], " ", "")
	}
	bake, github := list("docker-bake.hcl", `variable "CMDS" \{ default = "([^"]+)"`), list("github.yml", `\n\s+image: \[([^\]]+)\]`)
	if bake != github {
		t.Errorf("the bake file has the images %s, and GitHub builds %s", bake, github)
	}
}

// The build only sees what Dockerfile.dockerignore lets through. A file that it copies and doesn't see only shows once somebody builds that image.
func TestTheBuildSeesWhatItCopies(t *testing.T) {
	t.Parallel()
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(name) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	seen := regexp.MustCompile(`(?m)^!(.+)$`).FindAllStringSubmatch(read("Dockerfile.dockerignore"), -1)
	copies := regexp.MustCompile(`(?m)^COPY ([^-].*)$`).FindAllStringSubmatch(read("Dockerfile"), -1)
	if len(seen) == 0 || len(copies) == 0 {
		t.Fatal("this test can't read these files any more")
	}
	for _, c := range copies {
		sources := strings.Fields(c[1])
		for _, source := range sources[:len(sources)-1] {
			if !slices.ContainsFunc(seen, func(s []string) bool { return source == s[1] || strings.HasPrefix(source, s[1]+"/") }) {
				t.Errorf("the Dockerfile copies %s, and Dockerfile.dockerignore keeps that out", source)
			}
			if _, err := os.Stat(filepath.Join("../..", source)); err != nil {
				t.Errorf("the Dockerfile copies %s, which isn't there: %v", source, err)
			}
		}
	}
}

func TestWindowsScripts(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("github.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(raw), "\n  windows-scripts:\n")
	job, _, _ := strings.Cut(rest, "\n\n")
	if !ok || !strings.Contains(job, "permissions:\n      contents: read") ||
		strings.Contains(job, "secrets.") || strings.Contains(job, "write") || regexp.MustCompile(`(?m)^ +needs:.*windows-scripts`).Match(raw) {
		t.Fatal("the Windows checks need their own read-only job, independent of the images")
	}
	if !strings.Contains(job, "runs-on: ${{ matrix.os }}") || !strings.Contains(job, "os: [windows-2022, windows-2025]") {
		t.Fatal("run script checks on both Windows Server images")
	}
	if !strings.Contains(job, "fail-fast: false") || strings.Count(job, "if ($failed) { throw") != 2 {
		t.Error("each image and each script says what it finds, also if another one fails")
	}
	for _, shell := range []string{"powershell", "pwsh"} {
		_, commands, found := strings.Cut(job, "shell: "+shell+"\n")
		commands, _, _ = strings.Cut(commands, "\n      - ")
		if strings.Contains(commands, "PANOPTES_NPS_INSTALL_TEST: '1'") != (shell == "powershell") {
			t.Errorf("only the Windows PowerShell step should run the installer on %s", shell)
		}
		if shell == "powershell" && !strings.Contains(commands, "}\n          if ($env:PANOPTES_NPS_INSTALL_TEST -ne 'done') { throw") {
			t.Error("Windows PowerShell must fail without the installation test")
		}
		if !found || !strings.Contains(commands, "Get-ChildItem -Path './tools/*/Test-*.ps1' -File") ||
			!strings.Contains(commands, "if (!$tests.Count)") || !strings.Contains(commands, "& $test.FullName") {
			t.Errorf("%s must run every script test and report an empty list", shell)
		}
	}
}
