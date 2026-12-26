package cpe

import "testing"

// The number of the build says which one it is. The letter and the day say nothing more, but 4.2.6 only has a day.
func TestVersionsOfQNAP(t *testing.T) {
	t.Parallel()
	qts, hero := Product{"qnap", "qts"}, Product{"qnap", "quts_hero"}
	for _, tt := range []struct {
		p    Product
		a, b string
		want int
	}{
		{qts, "9.1.4.7596", "9.1.4.7597", -1},
		{qts, "9.1.4.7596", "9.1.10.7001", -1},
		{qts, "9.1.4.7596-build_20200101", "9.1.4.7596", 0},
		{hero, "h9.1.4.7596", "9.1.4.7596", 0},
		{hero, "h9.1.4.7596", "h9.2", -1},
		{qts, "4.2.6-build_20200101", "4.2.6-20200102", -1},
		{qts, "4.2.6-build_20200101", "4.2.6", 1},
		{Product{"example", "server"}, "h9.1.4", "9.1.4", -1}, // elsewhere, a letter counts
	} {
		if got := ParseVersion(tt.p, tt.a).Compare(ParseVersion(tt.p, tt.b)); got != tt.want {
			t.Errorf("%s: %s and %s compare as %d, want %d", tt.p.Name, tt.a, tt.b, got, tt.want)
		}
	}
	for version, want := range map[string]string{
		"9.1.4.7596": "9.1", "h9.1.4.7596": "9.1", "h9.1": "9.1", "4.4.3.1421": "4.4", "4.3.6.2441": "4.3.6", "4.3.3.2420": "4.3.3", "4.2.6-20200131": "4.2.6",
		"4.3": "", "9": "", "": "", "unknown": "",
	} {
		if got := hero.Branch(version); got != want {
			t.Errorf("%s is of the branch %q, want %q", version, got, want)
		}
	}
	for version, want := range map[string][3]string{
		"cpe:2.3:o:qnap:qts:9.1.4.7596:build_20200101:*:*:*:*:*:*":       {"9.1.4.7596", "*", "one"},
		"cpe:2.3:o:qnap:qts:9.1.4.7596:-:*:*:*:*:*:*":                    {"9.1.4.7596", "-", "one"},
		"cpe:2.3:o:qnap:qts:9.1.4.7596:beta1:*:*:*:*:*:*":                {"9.1.4.7596", "*", "one"},
		"cpe:2.3:o:qnap:qts:4.2.6:build_20200101:*:*:*:*:*:*":            {"4.2.6", "build_20200101", "one"},
		"cpe:2.3:o:qnap:quts_hero:h9.1.4:*:*:*:*:*:*:*":                  {"h9.1.4", "*", "several"},
		"cpe:2.3:o:qnap:quts_hero:h9.1.4.7596:*:*:*:*:*:*:*":             {"h9.1.4.7596", "*", "one"},
		"cpe:2.3:o:qnap:quts_hero:h9.1.4.7596.0.1:*:*:*:*:*:*:*":         {"h9.1.4.7596.0.1", "*", "one"},
		"cpe:2.3:a:example:server:9.1.4.7596:build_20200101:*:*:*:*:*:*": {"9.1.4.7596", "build_20200101", "one"},
	} {
		n, err := Parse(version)
		if err != nil {
			t.Fatal(err)
		}
		n = n.Normalize()
		is := "several"
		if n.Span().Exact() {
			is = "one"
		}
		if got := [3]string{n.Version, n.Update, is}; got != want {
			t.Errorf("%s is %q, want %q", version, got, want)
		}
	}
}
