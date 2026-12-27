package images_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var (
	action    = regexp.MustCompile(`(?m)^\s*(?:- )?uses:\s*(\S+)(.*)$`)
	pinned    = regexp.MustCompile(`^[\w.-]+/[\w./-]+@[0-9a-f]{40}$`)
	workflows = []string{"github.yml", "pages.yml", "windows-dhcp.yml"}
)

// Actions run with a token that can put images on the registry, so a tag that somebody else can move isn't enough. And code from
// elsewhere never runs with such a token, which is what pull_request_target would do.
func TestActionsArePinned(t *testing.T) {
	t.Parallel()
	for _, name := range workflows {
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

// What builds the website runs code of a pull request. Only the job that publishes gets a token for that, and it runs nothing of ours.
func TestOnlyMainPublishesTheWebsite(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("pages.yml")
	if err != nil {
		t.Fatal(err)
	}
	build, publish, ok := strings.Cut(string(raw), "\n  publish:\n")
	if !ok || regexp.MustCompile(`(?m)^ +[\w-]+: write`).MatchString(build) || strings.Contains(string(raw), "secrets.") {
		t.Error("the job that builds must not get a token that can write")
	}
	if !strings.Contains(publish, "if: github.event_name == 'push'") || strings.Contains(publish, "run:") || strings.Contains(publish, "checkout") {
		t.Error("the job that publishes has to be for main alone, and to run nothing but the action")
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

// The installer of the DHCP sender runs beside a real DHCP server. That takes long and can fail for reasons of its own, so it's a workflow
// that the images don't wait for.
func TestWindowsDHCP(t *testing.T) {
	t.Parallel()
	read := func(name string) string {
		raw, err := os.ReadFile(name) //nolint:gosec // our own files
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	flow := read("windows-dhcp.yml")
	if !strings.Contains(flow, "\npermissions:\n  contents: read\n") || strings.Contains(flow, "secrets.") || strings.Contains(flow, ": write") || strings.Contains(flow, "pull_request") {
		t.Error("it may only read, and runs nothing from elsewhere")
	}
	if !strings.Contains(flow, "\nconcurrency:\n  group: windows-dhcp\n") {
		t.Error("it needs a group of its own, or the images wait for it")
	}
	for _, path := range []string{"tools/dhcp/**", "tools/shared/**", ".github/workflows/windows-dhcp.yml"} {
		if !strings.Contains(flow, "\n      - "+path+"\n") {
			t.Errorf("it has to run when %s changes", path)
		}
	}
	if problems := quietFailures(flow); len(problems) != 0 {
		t.Error("it must fail unless the installation test ran to its end:", strings.Join(problems, ", "))
	}
	for what, change := range map[string][2]string{
		"the job may fail":               {"\n    runs-on: windows-2022\n", "\n    runs-on: windows-2022\n    continue-on-error: true\n"},
		"the job is left out":            {"\n    runs-on: windows-2022\n", "\n    runs-on: windows-2022\n    if: false\n"},
		"the installation may fail":      {"\n      - name: " + dhcpInstallation + "\n", "\n      - name: " + dhcpInstallation + "\n        continue-on-error: true\n"},
		"it may fail by an expression":   {"\n      - name: " + dhcpInstallation + "\n", "\n      - name: " + dhcpInstallation + "\n        continue-on-error: ${{ true }}\n"},
		"the installation is left out":   {"\n      - name: " + dhcpInstallation + "\n", "\n      - name: " + dhcpInstallation + "\n        if: false\n"},
		"the installation is gone":       {"\n      - name: " + dhcpInstallation + "\n", "\n      - name: Something else\n"},
		"the role may be missing":        {"\n      - name: Install the DHCP role\n", "\n      - name: Install the DHCP role\n        continue-on-error: true\n"},
		"nobody looks whether it's done": {"if ($env:PANOPTES_DHCP_INSTALL_TEST -ne 'done') { throw", "if ($false) { throw"},
		"the test isn't switched on":     {"PANOPTES_DHCP_INSTALL_TEST: '1'", "PANOPTES_DHCP_INSTALL_TEST: '0'"},
		"two steps may fail":             {"\n      - name: " + dhcpQuestions + "\n", "\n      - name: " + dhcpQuestions + "\n        continue-on-error: true\n        run: exit 1\n      - name: " + dhcpQuestions + "\n"},
	} {
		if broken := strings.Replace(flow, change[0], change[1], 1); broken == flow {
			t.Errorf("%s: there's nothing to change", what)
		} else if len(quietFailures(broken)) == 0 {
			t.Errorf("%s, and nobody notices", what)
		}
	}
	if strings.Contains(read("github.yml"), "PANOPTES_DHCP_INSTALL_TEST") {
		t.Error("the images must not wait for a DHCP server")
	}
}

// The steps beside a real DHCP server. The second one only asks it something, for the summary of the job. So it's the only one that may fail.
const (
	dhcpInstallation = "The installer beside a real DHCP server"
	dhcpQuestions    = "What a real DHCP server says about its options"
)

// quietFailures says how the installation test beside a DHCP server could fail, or not run at all, without turning the workflow red.
func quietFailures(flow string) (problems []string) {
	type step struct {
		Name, If, Run string
		Continue      any `yaml:"continue-on-error"`
		Env           map[string]string
	}
	var file struct {
		Jobs map[string]struct {
			If       string
			Continue any `yaml:"continue-on-error"`
			Steps    []step
		}
	}
	if err := yaml.Unmarshal([]byte(flow), &file); err != nil {
		return []string{err.Error()}
	}
	job, ok := file.Jobs["windows-dhcp"]
	if !ok || len(file.Jobs) != 1 {
		return []string{"there has to be one job, windows-dhcp"}
	}
	if job.If != "" || job.Continue != nil {
		problems = append(problems, "the job may be left out or fail")
	}
	role, installed, asked := false, false, 0
	for _, s := range job.Steps {
		if s.Name == dhcpQuestions {
			asked++
			continue
		}
		if s.If != "" || s.Continue != nil {
			problems = append(problems, fmt.Sprintf("the step %q may be left out or fail", s.Name))
		}
		role = role || strings.Contains(s.Run, "Install-WindowsFeature -Name DHCP")
		installed = installed || role && s.Name == dhcpInstallation && s.Env["PANOPTES_DHCP_INSTALL_TEST"] == "1" && strings.Contains(s.Run, "& ./tools/dhcp/Test-ScheduledDhcpLeases.ps1") &&
			strings.Contains(s.Run, "if ($env:PANOPTES_DHCP_INSTALL_TEST -ne 'done') { throw")
	}
	if !installed {
		problems = append(problems, "the installation test doesn't run after the role, or nobody looks whether it ran to its end")
	}
	if asked > 1 {
		problems = append(problems, "only one step may fail")
	}
	return problems
}
