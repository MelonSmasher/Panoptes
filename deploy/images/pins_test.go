// Package images_test checks the recipes of the images.
package images_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	digest  = regexp.MustCompile(`@sha256:[0-9a-f]{64}\b`)
	stage   = regexp.MustCompile(`(?i)\sAS\s+(\S+)$`)
	fetches = regexp.MustCompile(`\b(curl|wget|git clone|npx|pip install|corepack)\b|\bnpm (install|i|exec)\b|\bpnpm (dlx|add)\b|\bgo (install|run) \S+@`)
)

// Whatever an image downloads is checked against something that's in this repository, or signed by Debian. A version alone, or a
// tag, is only what a registry says it is on that day.
func TestDownloadsAreChecked(t *testing.T) {
	t.Parallel()
	var recipes []string
	for _, pattern := range []string{"Dockerfile", "*/Dockerfile", "../vm/Dockerfile", "../../e2e/Dockerfile"} {
		found, err := filepath.Glob(pattern)
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: found %q, %v", pattern, found, err)
		}
		recipes = append(recipes, found...)
	}
	for _, recipe := range recipes {
		raw, err := os.ReadFile(recipe)
		if err != nil {
			t.Fatal(err)
		}
		own := map[string]bool{"scratch": true}
		for i, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			instruction, rest, _ := strings.Cut(line, " ")
			switch {
			case strings.HasPrefix(line, "# syntax="):
				if !digest.MatchString(line) {
					t.Errorf("%s:%d: the syntax has no digest: %s", recipe, i+1, line)
				}
			case strings.HasPrefix(line, "#"):
			case instruction == "FROM":
				if base, _, _ := strings.Cut(rest, " "); !own[base] && !digest.MatchString(base) {
					t.Errorf("%s:%d: the base has no digest: %s", recipe, i+1, line)
				}
				if m := stage.FindStringSubmatch(line); m != nil {
					own[m[1]] = true
				}
			case instruction == "ADD":
				if strings.Contains(rest, "://") && !strings.Contains(rest, "--checksum=sha256:") {
					t.Errorf("%s:%d: a download without a checksum: %s", recipe, i+1, line)
				}
			case fetches.MatchString(line):
				t.Errorf("%s:%d: nothing checks what this downloads: %s", recipe, i+1, line)
			}
		}
	}
}
