package api

import (
	"fmt"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

func TestVersionsInWords(t *testing.T) {
	t.Parallel()
	const every = "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"
	for _, tt := range []struct {
		criterion match.Criterion
		want      string
	}{
		{match.Criterion{Criteria: every, StartIncluding: "1.0", EndExcluding: "1.25.3"}, "from 1.0 before 1.25.3"},
		{match.Criterion{Criteria: every, StartExcluding: "1.0", EndIncluding: "1.25.2"}, "after 1.0 up to 1.25.2"},
		{match.Criterion{Criteria: every, StartIncluding: "1.24.0", EndIncluding: "1.24.0"}, "1.24.0"},
		{match.Criterion{Criteria: every}, "every version"},
		{match.Criterion{Criteria: "cpe:2.3:a:f5:nginx:1.24.0:-:*:*:*:*:*:*"}, "1.24.0"},
		{match.Criterion{Criteria: "cpe:2.3:a:f5:nginx:1.24.0:rc1:*:*:*:*:*:*"}, "1.24.0 rc1"},
		{match.Criterion{Criteria: "cpe:2.3:a:f5:nginx:1.24.*:*:*:*:*:*:*:*"}, "1.24.x"},
		{match.Criterion{Criteria: "something"}, "something"},
	} {
		if got := criterionText(tt.criterion); got != tt.want {
			t.Errorf("%+v is %q, want %q", tt.criterion, got, tt.want)
		}
	}
	var many []match.Criterion
	for i := range 15 {
		v := string(rune('a' + i))
		many = append(many, match.Criterion{Criteria: every, EndExcluding: v}, match.Criterion{Criteria: every, EndExcluding: v})
	}
	if got := versionsOf(many); len(got) != maxVersions+1 || got[0] != "before a" || got[maxVersions] != "5 more" {
		t.Errorf("many are %q", got)
	}
	if got := versionsOf(nil); !slices.Equal(got, nil) {
		t.Errorf("none are %q", got)
	}
}

// Whoever reads a caveat doesn't know our words for them.
func TestEveryCaveatIsExplained(t *testing.T) {
	t.Parallel()
	for _, c := range []match.Caveat{match.Packaged, match.PartOfVersion, match.Update, match.Edition, match.Unspecific, match.EveryVersion, match.Conditional, match.Branches, match.Loose, match.Unrepaired, match.Disputed, match.FIPS, match.OtherNumbers, match.System, match.Client, match.PassedOn, match.HTTP2, match.GSSAPI, match.Ciphers, match.Model, match.OlderLine} {
		if caveatText(c) == string(c) {
			t.Errorf("nothing explains %q", c)
		}
	}
}

func TestWhatItNeeds(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		names    []string
		software bool
		want     string
	}{
		{[]string{"Alpine Linux"}, false, "It only matters on Alpine Linux, and Panoptes doesn't know this device's system."},
		{[]string{"Windows", "macOS"}, false, "It only matters on Windows or macOS, and Panoptes doesn't know this device's system."},
		{[]string{"A", "B", "C", "D", "E"}, false, "It only matters on A, B, C, or 2 more, and Panoptes doesn't know this device's system."},
		{[]string{"PHP"}, true, "It only matters together with PHP, and Panoptes hasn't seen that here."},
		{nil, false, "It only matters on some systems, or together with other software, and Panoptes doesn't know whether that's so here."},
	} {
		if got := systemText(tt.names, tt.software); got != tt.want {
			t.Errorf("%q: %s", tt.names, got)
		}
	}
}

func TestPagesOfVulnerabilities(t *testing.T) {
	t.Parallel()
	var all []*standing
	add := func(n int, v standing) {
		for range n {
			one := v
			one.ID = fmt.Sprintf("CVE-2024-%04d", len(all))
			all = append(all, &one)
		}
	}
	add(150, standing{Severity: "low", CVSS: 2, Likely: 1})
	add(30, standing{Severity: "critical", CVSS: 9.8, Possible: 2})
	add(5, standing{Severity: "critical", CVSS: 9.8, KEV: true, Suppressed: 1})
	add(120, standing{Severity: "medium", KEV: true, Likely: 1})
	add(10, standing{Severity: "critical", KEV: true, Possible: 1})
	add(40, standing{Severity: "critical", Likely: 1})
	slices.SortFunc(all, mattersMore)

	var got []string
	seen := map[string]bool{}
	var after *standing
	for n := 1; ; n++ {
		some, next := page(all, after)
		if want := map[int]int{1: 130, 2: 100, 3: 100, 4: 25}[n]; len(some) != want {
			t.Errorf("answer %d has %d, want %d", n, len(some), want)
		}
		for _, v := range some {
			if seen[v.ID] {
				t.Errorf("%s comes twice", v.ID)
			}
			seen[v.ID] = true
			kind := fmt.Sprintf("%s kev=%t %d %d %d", v.Severity, v.KEV, v.Likely, v.Possible, v.Suppressed)
			if len(got) == 0 || got[len(got)-1] != kind {
				got = append(got, kind)
			}
		}
		if next == "" {
			break
		}
		var err error
		if after, err = parseStanding(next); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != len(all) {
		t.Errorf("there are %d of %d in the answers", len(seen), len(all))
	}
	want := []string{"medium kev=true 1 0 0", "critical kev=true 0 1 0", "critical kev=false 1 0 0", "low kev=false 1 0 0", "critical kev=false 0 2 0", "critical kev=true 0 0 1"}
	if !slices.Equal(got, want) {
		t.Errorf("they come as\n%q, want\n%q", got, want)
	}

	// The one that the cursor is about has gone in the meantime.
	some, next := page(all, nil)
	last := slices.Index(all, some[len(some)-1])
	after, err := parseStanding(next)
	if err != nil {
		t.Fatal(err)
	}
	if rest, _ := page(slices.Delete(slices.Clone(all), last, last+1), after); rest[0] != all[last+1] {
		t.Errorf("it goes on with %+v, want %+v", rest[0], all[last+1])
	}
	for _, bad := range []string{"x", "e30", "!", "bnVsbA"} {
		if _, err := parseStanding(bad); err == nil {
			t.Errorf("%q is taken for a cursor", bad)
		}
	}
}
