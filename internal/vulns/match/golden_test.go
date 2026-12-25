package match

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	gocmp "github.com/google/go-cmp/cmp"
)

var update = flag.Bool("update", false, "write the golden files")

// nvd returns real records of the NVD: the configurations of each CVE.
func nvd(t *testing.T) map[string][]Configuration {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cves map[string][]Configuration
	if err := json.Unmarshal(raw, &cves); err != nil {
		t.Fatal(err)
	}
	return cves
}

// names turns "vendor:product:version" into CPE names of applications.
func names(list string) []string {
	var out []string
	for _, item := range strings.Fields(list) {
		parts := strings.SplitN(item, ":", 3)
		if len(parts) != 3 {
			out = append(out, item)
			continue
		}
		version := parts[2]
		for _, quote := range []string{":", "+", "~"} {
			version = strings.ReplaceAll(version, quote, `\`+quote)
		}
		out = append(out, "cpe:2.3:a:"+parts[0]+":"+parts[1]+":"+version+":*:*:*:*:*:*:*")
	}
	return out
}

func (m Match) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s fits %s", m.Confidence, m.CPE, m.Criterion.Criteria)
	for _, bound := range [][2]string{
		{"from", m.Criterion.StartIncluding}, {"after", m.Criterion.StartExcluding},
		{"up to", m.Criterion.EndIncluding}, {"before", m.Criterion.EndExcluding},
	} {
		if bound[1] != "" {
			fmt.Fprintf(&b, " %s %s", bound[0], bound[1])
		}
	}
	for _, c := range m.Caveats {
		fmt.Fprintf(&b, ", caveat: %s", c)
	}
	if m.Platform != AnyPlatform {
		fmt.Fprintf(&b, ", platform %s", m.Platform)
	}
	return b.String()
}

// sameRules checks that the matches in a golden file only change together with Rules. A file next to it has
// the last ones, and a hash of the matches that they gave.
func sameRules(t *testing.T, golden, matches string) {
	t.Helper()
	path := filepath.Join("testdata", golden+".rules")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	now := fmt.Sprintf("%d %x\n", Rules, sha256.Sum256([]byte(matches)))
	rules, _, _ := strings.Cut(string(raw), " ")
	switch {
	case now == string(raw):
	case rules == strconv.Itoa(Rules):
		t.Fatalf("the matches have changed. If that's because of the rules, raise Rules in match.go, so that every device is compared again. "+
			"If only the samples are others, write this into %s: %s", path, now)
	case *update:
		if err := os.WriteFile(path, []byte(now), 0o600); err != nil {
			t.Fatal(err)
		}
	default:
		t.Errorf("Rules is %d now, and %s is about %s: write the golden files again", Rules, path, rules)
	}
}

func TestGoldenMatches(t *testing.T) {
	t.Parallel()
	cves := nvd(t)
	var ids []string
	for id := range cves {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
	raw, err := os.ReadFile(filepath.Join("testdata", "software.txt"))
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line+"|||", "|")
		s := New(Service{CPEs: names(fields[2]), OS: strings.TrimSpace(fields[1])}, Service{CPEs: names(fields[3]), OS: strings.TrimSpace(fields[4])})
		fmt.Fprintf(&got, "%s\n", strings.TrimSpace(fields[0]))
		found := false
		for _, id := range ids {
			if m, ok := s.Evaluate(cves[id]); ok {
				fmt.Fprintf(&got, "  %s %s\n", id, m.summary())
				found = true
			}
		}
		if !found {
			got.WriteString("  nothing\n")
		}
	}
	path := filepath.Join("testdata", "matches.txt")
	sameRules(t, "matches", got.String())
	if *update {
		if err := os.WriteFile(path, []byte(got.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := gocmp.Diff(string(want), got.String()); diff != "" {
		t.Errorf("the matches have changed (-want +got):\n%s", diff)
	}
}
