// Package lifecycle has no program: the scripts here restore and upgrade an installation, and this tests
// what can be tested about them without one.
package lifecycle

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// upgrade.sh has the Dockerfile and compose.yaml of the end-to-end tests say something else, line by line. When one
// of those lines changes, it can't. It says so, but no train runs it, so this tries it.
func TestUpgradeFollowsTheImage(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("upgrade.sh")
	if err != nil {
		t.Fatal(err)
	}
	for file, must := range map[string]string{"Dockerfile": "\ncd e2e/new\n", "compose.yaml": "TestNewInstallation"} {
		edit := regexp.MustCompile(`(?m)^\s*sed -i ('.*') "\$work/tree/e2e/` + regexp.QuoteMeta(file) + `"$`).FindSubmatch(script)
		if edit == nil {
			t.Errorf("upgrade.sh doesn't change %s any more", file)
			continue
		}
		out, err := exec.CommandContext(t.Context(), "sh", "-c", "sed "+string(edit[1])+" ../"+file).Output() //nolint:gosec // from the repository
		if err != nil || !strings.Contains(string(out), must) {
			t.Errorf("%s has changed, and upgrade.sh has to follow it (%v)", file, err)
		}
	}
}
