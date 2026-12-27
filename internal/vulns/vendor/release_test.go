package vendor

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Real records of makers who repair releases one by one, and what they mean for some versions. Nobody can tell from the version
// whether what they need is switched on, so all of it is only possible.
func TestRepairsByRelease(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("testdata", "releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records map[string][]Statement
	if err := json.Unmarshal(b, &records); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ cve, product, open, repaired string }{
		// Repaired in 11.1.2-h16, 11.1.3-h13, 11.1.4-h7 and 11.1.5. The range ends at the first of them.
		{"CVE-2024-3393", "paloaltonetworks:pan-os", "11.1.0 11.1.2-h15 11.1.3-h1 11.1.4-h6 11.2.2 10.2.9-h18", "11.1.2-h16 11.1.3-h13 11.1.4-h7 11.1.5 11.1.5-h1 11.2.3 10.2.7 10.2.9-h19 10.2.14 10.1.13"},
		// All of the repairs are in the end of the range, in no order.
		{"CVE-2026-0257", "paloaltonetworks:pan-os", "12.1.4-h5 12.1.5 12.1.6-h2 11.2.11 11.1.5 11.1.14 10.2.18-h5", "12.1.4-h6 12.1.7 11.2.12 11.1.4-h33 11.1.15 10.2.18-h6 10.2.19"},
		// Before the first range, all older branches are affected too. 23.2 is repaired in 23.2R1-S2 and 23.2R2.
		{"CVE-2024-30395", "juniper:junos", "20.4R3-S9.2 21.2R3-S6.11 23.2R1.14 23.2R1-S1.5", "21.2R3-S7.7 22.4R3.25 23.2R1-S2.3 23.2R2.21 23.4R1.9"},
		{"CVE-2024-30395", "juniper:junos_os_evolved", "21.3R3-S4.2 23.2R1-S1.5", "21.3R3-S5.10 23.2R1-S2.3 23.2R2.21"},
		{"CVE-2026-101995", "juniper:junos", "23.2R2-S7.6 24.4R2-S4.3 26.2R1-S1.4", "23.2R2-S7.7 24.4R2-S5.1 26.2R1-S2.2"},
		// 22.2 gets no repair any more.
		{"CVE-2026-21910", "juniper:junos", "22.2R1.9 22.2R3-S6.5", "22.3R1.11"},
		// Lines beside the others. 23.4X100 has no repair, and 25.2X100 got one in D35.
		{"CVE-2026-101995", "juniper:junos_os_evolved", "23.4X100-D10.5 25.2X100 25.2X100-D30.2 25.4X300-D39.1 25.2R2-S1.4", "25.2X100-D35.4 25.2X100-D40 25.4X300-D40.1 25.2R2-S2.1 26.2R1-S2.2"},
		// "22.2-EVO" without an end is all of 22.2. "All versions from 22.2R1-EVO", says the text.
		{"CVE-2024-39519", "juniper:junos_os_evolved", "22.1R1.5 22.2R1.8 22.2R3-S6.2 22.3R1-S1 22.4R1.9", "21.4R3-S8.1 22.4R2.4 23.2R1"},
		// "Up to and including 4.33.1" means 4.33.1F as well.
		{"CVE-2025-1260", "arista:eos", "4.33.0F 4.33.1 4.33.1F 4.32.3M", "4.33.2F 4.32.4M 4.34.0F"},
	} {
		statements, ok := records[tt.cve]
		if !ok {
			t.Errorf("there's no sample of %s", tt.cve)
			continue
		}
		said := Read(statements)
		for versions, want := range map[string]string{tt.open: "possible", tt.repaired: ""} {
			for version := range strings.FieldsSeq(versions) {
				got := ""
				if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:o:" + tt.product + ":" + strings.ToLower(version) + ":*:*:*:*:*:*:*"}}).Weigh(nil, said); ok {
					got = string(m.Confidence)
				}
				if got != want {
					t.Errorf("%s: %s %s is %q, want %q", tt.cve, tt.product, version, got, want)
				}
			}
		}
	}
}

func TestReleases(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct{ versions, want string }{
		"one repair for all":             {`{"version":"11.2.0","lessThan":"11.2.3","status":"affected"}`, "[11.2.0..11.2.3)"},
		"one release left out":           {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.4-h2","status":"affected"}`, "[11.1.0..11.1.2-h1) [11.1.3..11.1.4-h2)"},
		"the next release has it":        {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.3, 11.1.4-h2","status":"affected"}`, "[11.1.0..11.1.2-h1)"},
		"the end once more":              {`{"version":"11.1.0","lessThan":"11.1.4-h2","changes":[{"at":"11.1.4-h2","status":"unaffected"}],"status":"affected"}`, "[11.1.0..11.1.4-h2)"},
		"starts after the first repair":  {`{"version":"11.1.4","lessThan":"11.1.2-h1, 11.1.4-h2","status":"affected"}`, "[11.1.4..11.1.4-h2)"},
		"two branches":                   {`{"version":"11.0.0","lessThan":"11.0.2-h1, 11.1.3","status":"affected"}`, "[11.0..11.2) branches"},
		"one that can't be read":         {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.x","status":"affected"}`, "[11.1..11.2) branches"},
		"it comes back":                  {`{"version":"11.1.0","lessThan":"11.1.4","changes":[{"at":"11.1.2","status":"unaffected"},{"at":"11.1.3","status":"affected"}],"status":"affected"}`, "[11.1..11.2) branches"},
		"a branch without a repair":      {`{"version":"11.0","lessThan":"11.0*","status":"affected"}`, "[11.0..11.1)"},
		"another branch as the end":      {`{"version":"11.0","lessThan":"11.1*","status":"affected"}`, "[11.0..11.2) branches"},
		"up to and including":            {`{"version":"11.1.0","lessThanOrEqual":"11.1.4-h2","status":"affected"}`, "[11.1..11.2) branches"},
		"another range can be read":      {`{"version":"11.1.0","lessThan":"soon","status":"affected"},{"version":"11.2.0","lessThan":"11.2.3","status":"affected"}`, "[11.2.0..11.2.3) [11.1..11.2) branches"},
		"nothing at all":                 {`{"version":"see the advisory","status":"affected"}`, ""},
		"before something, by its words": {`{"version":"all version prior to","lessThan":"11.1.4,","status":"affected"}`, "[..11.1) branches [11.1..11.1.4)"},
		"all of it":                      {`{"version":"8.1.*","status":"affected"},{"version":"9.0","lessThan":"All","status":"affected"},{"version":"9.1","lessThanOrEqual":"All","status":"affected"}`, "[8.1..8.2) [9.0..9.1) [9.1..9.2)"},
		"other branches are fine":        {`{"version":"8.1.*","status":"unaffected"},{"version":"9.0","lessThan":"9.0.9","status":"affected"},{"version":"10.2","lessThan":"All","status":"unaffected"},{"version":"12.1.0","lessThan":"11.2.8","status":"unaffected"}`, "[9.0..9.0.9)"},
		"repaired in the end":            {`{"version":"9.0.10","lessThan":"9.0*","changes":[{"at":"9.0.15","status":"unaffected"}],"status":"affected"}`, "[9.0.10..9.0.15)"},
		"all of a branch":                {`{"version":"11.1","status":"affected"}`, "[11.1..11.2)"},
	} {
		var s Statement
		if err := json.Unmarshal([]byte(`{"vendor":"Palo Alto Networks","product":"PAN-OS","versions":[`+tt.versions+`]}`), &s); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := strings.ReplaceAll(says(Read([]Statement{s})), " conditional", ""); got != tt.want {
			t.Errorf("%s is read as %q, want %q", name, got, tt.want)
		}
	}
}

// What Juniper and others have written, or could write. If an entry can't be read, the branches that it names are possible, and nothing else
// is lost or gained by it.
func TestReleasesOfJunos(t *testing.T) {
	t.Parallel()
	const odd = `{"version":"21.4R2","lessThan":"21.4R3-8S","status":"affected"}`
	const clear = `,{"version":"22.4","lessThan":"22.4R2","status":"affected"}`
	const later = `,{"version":"23.4","lessThan":"23.4R2","status":"affected"}`
	for versions, want := range map[string]string{
		`{"version":"all versions prior to 21.4R3-S5","status":"affected"}`:       "[..21.5) branches",
		`{"version":"21.4R3-S5 and earlier","status":"affected"}`:                 "[..21.5) branches",
		`{"version":"21.4R3 and later","status":"affected"}`:                      "[21.4..] branches",
		`{"version":"22.2R3, 21.4R3","status":"affected"}`:                        "[21.4..22.3) branches",
		`{"version":"12.1X46 versions prior to 12.1X46-D55","status":"affected"}`: "[12.1x46..12.1x47) branches",
		`{"version":"21.4","lessThan":"*","status":"affected"}`:                   "[21.4..] branches",
		`{"version":"21.1R1","lessThan":"21.*","status":"affected"}`:              "[21.1..22) branches",
		`{"version":"22.2","lessThan":"22.2r2-s122.2r3","status":"affected"}`:     "[22.2..22.3) branches",
		`{"version":"23,2","lessThan":"23.2R1-S1, 23.2R2","status":"affected"}`:   "[..23.3) branches",
		`{"version":"21.1R1","lessThanOrEqual":"21.3R2","status":"affected"}`:     "[21.1..21.4) branches",
		odd + clear: "[22.4..22.4r2) [21.4..21.5) branches",
		// What's fine by another entry stays fine.
		odd + clear + `,{"version":"0","lessThan":"21.4R2","status":"unaffected"}`:                                          "[22.4..22.4r2) [21.4r2..21.5) branches",
		odd + clear + `,{"version":"21.4R3-S5","status":"unaffected"}`:                                                      "[22.4..22.4r2) [21.4..21.4r3-s5) branches [21.4r3-s6..21.5) branches",
		`{"version":"25.2X100-D10","lessThan":"soon","status":"affected"},{"version":"25.2X100-D30","status":"unaffected"}`: "[25.2x100..25.2x100-d30) branches [25.2x100-d30-s1..25.2x101) branches",
		odd + clear + `,{"version":"21.4","status":"unaffected"}`:                                                           "[22.4..22.4r2)",
		// That's how Juniper says where it began.
		`{"version":"0","lessThan":"23.2R2-S7.7","status":"affected"},{"version":"0","lessThan":"22.1R1","status":"unaffected"}` + later:             "[22.1..23.2r2-s7.7) [23.4..23.4r2)",
		`{"version":"23.1","lessThan":"23.2R2-S3","status":"affected"},{"version":"0","lessThanOrEqual":"23.1R1","status":"unaffected"}` + later:     "[23.1r1-s1..23.2r2-s3) [23.4..23.4r2)",
		`{"version":"21.4","lessThan":"21.4R3-S6","status":"affected"},{"version":"21.4","lessThan":"21.4R1","status":"unaffected"}`:                 "[21.4..21.4r3-s6)",
		`{"version":"23.4","lessThan":"23.4R2-S4","status":"affected"},{"version":"all version prior to","lessThan":"23.4R1","status":"unaffected"}`: "[23.4..23.4r2-s4)",
		`{"version":"23.4","lessThan":"23.4R2-S4","status":"affected"},{"version":"23.4R1-8S","status":"unaffected"}`:                                "[23.4..23.4r2-s4) branches",
		// It ends where the next one begins, and a branch that's repaired by another one is.
		`{"version":"21.4","lessThan":"*","status":"affected"}` + clear + `,{"version":"23.2","lessThan":"23.2R2","status":"affected"}`: "[22.4..22.4r2) [23.2..23.2r2) [21.4..22.4) branches",
		`{"version":"21.1R1","lessThan":"21.*","status":"affected"},{"version":"21.3","lessThan":"21.3R3","status":"affected"}`:         "[21.3..21.3r3) [21.1..21.3r3) branches [21.4..22) branches",
		odd + `,{"version":"21.4","lessThan":"21.4R1-S2","status":"affected"}`:                                                          "[21.4..21.4r1-s2) [21.4..21.5) branches",
		// Only 23.4 is in doubt.
		`{"version":"23.4R1-8S","status":"unaffected"},{"version":"22.2","lessThan":"22.2R3","status":"affected"}` + later:    "[22.2..22.2r3) [23.4..23.4r2) branches",
		`{"version":"some","status":"unaffected"}` + clear:                                                                    "[22.4..22.4r2) branches",
		`{"version":"19.4R3-S4","lessThan":"19.4*","changes":[{"at":"19.4R3-S9","status":"unaffected"}],"status":"affected"}`: "[19.4r3-s4..19.4r3-s9)",
		`{"version":"20.1","lessThan":"20.1*","changes":[{"at":"20.1R1","status":"affected"}],"status":"affected"}`:           "[20.1..20.2) branches",
		// And what's clear by another one stays clear.
		`{"version":"0","lessThan":"soon 21.2","status":"affected"},{"version":"21.1","lessThan":"21.1R3","status":"affected"}`: "[21.1..21.1r3) [..21.1r3) branches [21.2..21.3) branches",
		// Lines beside the others.
		`{"version":"23.4X99","status":"affected"}`:                                             "[23.4x99..23.4x100)",
		`{"version":"15.1X9","lessThan":"15.1X9*","status":"affected"}`:                         "[15.1x9..15.1x10)",
		`{"version":"21.2X50","lessThan":"21.2X50-D10-S1, 21.2X50-D12-S1","status":"affected"}`: "[21.2x50..21.2x50-d10-s1) [21.2x50-d11..21.2x50-d12-s1)",
		// Other ways to write the same.
		`{"version":"21.4","lessThan":"21.4-R3","status":"affected"}`:         "[21.4..21.4r3)",
		`{"version":"21.4-R2","lessThan":"21.4-R3","status":"affected"}`:      "[21.4r2..21.4r3)",
		`{"version":"21.4","lessThan":"21.4R2-EVO,","status":"affected"}`:     "[21.4..21.4r2)",
		`{"version":"20.3R1-EVO","lessThan":"20.3-EVO*","status":"affected"}`: "[20.3r1..20.4)",
	} {
		var s Statement
		if err := json.Unmarshal([]byte(`{"vendor":"Juniper Networks","product":"Junos OS Evolved","versions":[`+versions+`]}`), &s); err != nil {
			t.Fatalf("%s: %v", versions, err)
		}
		if got := strings.ReplaceAll(says(Read([]Statement{s})), " conditional", ""); got != want {
			t.Errorf("%s is read as %q, want %q", versions, got, want)
		}
	}
}

// What a device hears if one of the entries in a record is odd. It's told of what's clear, it can look up what's in doubt, and whatever has the
// repair by another entry has it.
func TestNextToAnOddEntry(t *testing.T) {
	t.Parallel()
	entry := func(version, end, status string) Version {
		if last, ok := strings.CutPrefix(end, "<="); ok {
			return Version{Version: version, LessThanOrEqual: last, Status: status}
		}
		return Version{Version: version, LessThan: end, Status: status}
	}
	const affected, unaffected, unknown = "affected", "unaffected", "unknown"
	for name, tt := range map[string]struct {
		entries             []Version
		told, doubted, fine string
	}{
		// A build is one build. The next one can have it.
		"unaffected up to a build": {[]Version{entry("23.2", "23.2R2-S8", affected), entry("0", "<=23.2R2-S7.6", unaffected)},
			"23.2R2-S7.7", "", "23.2R1.5 23.2R2-S7.5 23.2R2-S7.6 23.2R2-S8.1"},
		"one build is unaffected": {[]Version{entry("23.2", "23.2R2-S8", affected), entry("23.2R2-S7.6", "", unaffected)},
			"23.2R1.5 23.2R2-S7.5 23.2R2-S7.7", "", "23.2R2-S7.6 23.2R2-S8.1"},
		"up to a build of a release": {[]Version{entry("23.2", "23.2R2-S8", affected), entry("0", "<=23.2R2.5", unaffected)},
			"23.2R2.6 23.2R2-S1.1", "", "23.2R1.5 23.2R2.5"},
		"up to a build of a line beside": {[]Version{entry("25.2X100", "25.2X100-D35", affected), entry("0", "<=25.2X100-D30.2", unaffected)},
			"25.2X100-D30.3 25.2X100-D30-S1.1", "", "25.2X100-D30.2 25.2X100-D35.1"},
		"up to a release, with its builds": {[]Version{entry("23.2", "23.2R2-S8", affected), entry("0", "<=23.2R2", unaffected)},
			"23.2R2-S1.1 23.2R2-S7.7", "", "23.2R2.14"},

		// A repair of a release is none of the next one.
		"repaired once": {[]Version{entry("11.1.0", "11.1.2-h1", affected), entry("all versions prior to 11.2.1", "", affected)},
			"11.1.0 11.1.2", "10.2.5 11.1.3 11.1.10-h1 11.2.0", "11.1.2-h1 11.1.2-h4 12.1.0"},
		"repaired once, and from a release on": {[]Version{entry("11.1.0", "11.1.2-h1, 11.1.4", affected), entry("all versions prior to 11.2.1", "", affected)},
			"11.1.0 11.1.3-h5", "10.2.5 11.2.0", "11.1.2-h1 11.1.4 11.1.10-h1"},
		"a service release": {[]Version{entry("22.4", "22.4R2-S2", affected), entry("21.1R1", "22.*", affected)},
			"22.4R2.5 22.4R2-S1.3", "21.1R1.5 22.3R3.5 22.4R3.5", "22.4R2-S2.3 23.2R1.5"},
		"a service release, and from the next one on": {[]Version{entry("22.4", "22.4R2-S2, 22.4R3", affected), entry("21.1R1", "22.*", affected)},
			"22.4R2.5", "22.3R3.5", "22.4R2-S2.3 22.4R3.5 22.4R3-S5.4"},

		// A line beside the others is no next branch.
		"without an end, next to a line beside": {[]Version{entry("21.4", "*", affected), entry("21.4X100", "21.4X100-D10", affected)},
			"21.4X100-D5", "21.4R1.5 22.4R1.5 24.4R1.5", "21.2R3.5 21.4X100-D10"},
		"a line beside without an end": {[]Version{entry("23.4X100", "*", affected), entry("24.2", "24.2R2", affected)},
			"24.2R1.5", "23.4X100-D20 24.4R1.5", "23.4R1.5 24.2R2.5"},
		"without an end, next to a branch": {[]Version{entry("21.4", "*", affected), entry("22.4", "22.4R2", affected)},
			"22.4R1.5", "21.4R3.5 22.2R1.5", "22.4R2.5 23.2R1.5"},
		"and later": {[]Version{entry("21.4R3 and later", "", affected), entry("22.4", "22.4R2", affected)},
			"22.4R1.5", "21.4R3.5 22.2R1.5 23.2R1.5", "21.2R3.5 22.4R2.5"},

		// What somebody calls unknown isn't told, and everything next to it still is.
		"a branch is unknown": {[]Version{entry("9.0", "10.2.5", affected), entry("11.0", "11.0.2", affected), entry("9.1", "All", unknown)},
			"9.0.5 10.1.3 11.0.1", "9.1.0 9.1.5", "10.2.5 11.0.2"},
		"a release is unknown": {[]Version{entry("10.0", "10.0.5", affected), entry("11.0", "11.0.2", affected), entry("10.0.3", "", unknown)},
			"10.0.2 10.0.3-h1 10.0.4", "10.0.3", "10.0.5"},
		"unknown, and repaired once before": {[]Version{entry("22.4", "22.4R2", affected), entry("22.4R3", "22.4R3-S2", affected), entry("22.4R3", "", unknown)},
			"22.4R1.5 22.4R3-S1.2", "22.4R3.5", "22.4R2.5 22.4R3-S2.1"},
		"nobody knows what's unknown": {[]Version{entry("10.0", "10.0.5", affected), entry("some", "", unknown)},
			"", "10.0.2", "10.0.5"},
		"it can't be read what's unaffected": {[]Version{entry("9.0", "10.2.5", affected), entry("11.0", "11.0.2", affected), entry("9.1.x", "", unaffected)},
			"9.0.5 10.1.3", "9.1.5", "10.2.5"},
		"the end is before the start": {[]Version{entry("11.1.0", "11.1.11", affected), entry("11.2.0", "11.2.8", affected), entry("12.1.0", "11.2.8", unaffected)},
			"11.1.5", "11.2.5", "11.2.8 12.1.3"},
		"one range over several branches": {[]Version{entry("9.0", "10.2.5", affected), entry("9.1", "All", unknown)},
			"10.2.3", "9.0.5 9.1.5 10.1.3", "10.2.5"},
		"unknown, with two ends": {[]Version{entry("22.4", "22.4R3-S2", affected), entry("23.2", "23.2R2", affected), entry("22.4", "22.4R1-S2, 22.4R3", unknown)},
			"23.2R1.5", "22.4R1.5 22.4R1-S3.1 22.4R2.5 22.4R3.5", "22.4R3-S2.1"},
		"all of a branch, in words": {[]Version{entry("9.0", "10.2.5", affected), entry("9.1 All", "", unaffected)},
			"9.0.5 10.1.3", "", "9.1.5 10.2.5"},
	} {
		s, of := Statement{Vendor: "Palo Alto Networks", Product: "PAN-OS", Versions: tt.entries}, "paloaltonetworks:pan-os:"
		if strings.ContainsAny(tt.told+tt.doubted+tt.fine, "RX") {
			s.Vendor, s.Product, of = "Juniper Networks", "Junos OS", "juniper:junos:"
		}
		said := Read([]Statement{s})
		for want, versions := range map[string]string{"told": tt.told, "doubted": tt.doubted, "fine": tt.fine} {
			for version := range strings.FieldsSeq(versions) {
				got := "fine"
				is := "cpe:2.3:o:" + of + strings.ToLower(version) + ":*:*:*:*:*:*:*"
				if release, repair, ok := strings.Cut(version, "-h"); ok {
					is = "cpe:2.3:o:" + of + release + ":h" + repair + ":*:*:*:*:*:*"
				}
				if m, ok := match.New(match.Service{CPEs: []string{is}, Doubt: match.Conditional}).Weigh(nil, said); ok {
					got = "told"
					for _, c := range m.Caveats {
						if c != match.Conditional {
							got = "doubted"
						}
					}
				}
				if got != want {
					t.Errorf("%s: %s is %s, want %s (%s)", name, version, got, want, says(said))
				}
			}
		}
	}
}

// oddRounds is how many records TestAnOddEntryOnlyDoubts makes up for each maker.
const oddRounds = 500

// Whatever a record says, one more entry that's unknown, or that nobody can read, only ever makes versions less sure: nothing is told that wasn't
// before, and nothing looks healthy that didn't.
func TestAnOddEntryOnlyDoubts(t *testing.T) {
	t.Parallel()
	for _, maker := range []struct {
		vendor, product, of string
		p                   cpe.Product
		branches, releases  []string
	}{
		{"Juniper Networks", "Junos OS", "juniper:junos:", junos, []string{"21.4", "22.1", "22.2", "22.2X100", "22.4", "23.2"}, []string{"R1", "R1-S2", "R2", "R2-S1", "R2-S1.7", "R3", "R3-S4"}},
		{"Palo Alto Networks", "PAN-OS", "paloaltonetworks:pan-os:", panOS, []string{"9.1", "10.1", "10.2", "11.0", "11.1"}, []string{".0", ".2", ".2-h1", ".3", ".3-h4", ".5", ".9"}},
	} {
		r := rand.New(rand.NewPCG(1, 2))
		one := func(list []string) string { return list[r.IntN(len(list))] }
		release := func(branch string) string {
			if strings.Contains(branch, "X") {
				return branch + one([]string{"-D10", "-D10-S1", "-D10.4", "-D20", "-D30"})
			}
			return branch + one(maker.releases)
		}
		entry := func(status string) Version {
			b, other := one(maker.branches), one(maker.branches)
			v := Version{Version: b, Status: status, Type: one([]string{"", "custom"})}
			switch r.IntN(20) {
			case 0, 1, 2, 3, 4:
				v.LessThan = release(b)
			case 5, 6:
				v.Version, v.LessThan = one([]string{"0", "unspecified", "all versions prior to"}), release(b)
			case 7:
				v.Version, v.LessThan = release(b), release(b)
			case 8:
				v.LessThan = release(b) + ", " + release(b)
			case 9:
				v.LessThan = release(other)
			case 10:
				v.Version, v.LessThan = one([]string{b, release(b)}), one([]string{b + "*", "*", "All", b[:2] + ".*"})
			case 11:
				v.LessThan, v.Changes = b+"*", []Change{{At: release(b), Status: one([]string{"unaffected", "affected"})}}
			case 12:
				v.Version, v.LessThanOrEqual = one([]string{b, "0", release(b)}), one([]string{release(b), release(other), "All"})
			case 13:
				v.Version = release(b)
			case 14:
				v.Version = release(b) + one([]string{" and later", " and earlier", ", " + release(other), "-x", " All"})
			case 15:
				v.Version = one([]string{"all versions prior to ", "before ", "some of "}) + release(b)
			case 16:
				v.Version = one([]string{b + ".*", b + " All", b + ".x", strings.Replace(b, ".", ",", 1), "some", "0", "all"})
			case 17:
				v.LessThan = one([]string{"soon", release(b) + "x", release(b) + " " + release(other)})
			case 18:
				v.LessThan, v.Changes = release(b), []Change{{At: release(b), Status: "unaffected"}, {At: release(other), Status: "unaffected"}}
			}
			return v // or all of a branch
		}
		type device struct {
			version string
			is      match.Software
		}
		var devices []device
		for _, b := range append([]string{maker.branches[0][:2] + ".0", "30.1"}, maker.branches...) {
			list := []string{"R1.5", "R1-S1.3", "R1-S2.1", "R1-S3.1", "R2.5", "R2-S1.6", "R2-S1.7", "R2-S1.8", "R3.5", "R3-S4.2", "R3-S9.1"}
			if maker.p == panOS {
				list = []string{".0", ".1", ".2", ".2-h1", ".2-h3", ".3", ".3-h1", ".3-h4", ".4", ".5", ".8", ".9", ".14"}
			} else if strings.Contains(b, "X") {
				list = []string{"-D5.1", "-D10.3", "-D10.4", "-D10.5", "-D10-S1.2", "-D11", "-D20.1", "-D30.1", "-D40"}
			}
			for _, x := range list {
				devices = append(devices, device{b + x, match.New(match.Service{CPEs: []string{"cpe:2.3:o:" + maker.of + strings.ToLower(b+x) + ":*:*:*:*:*:*:*"}, Doubt: match.Conditional})})
			}
		}
		const fine, doubted, told = 0, 1, 2
		hears := func(s Statement) (out []int) {
			said := Read([]Statement{s})
			for _, d := range devices {
				m, ok := d.is.Weigh(nil, said)
				switch {
				case !ok:
					out = append(out, fine)
				case slices.ContainsFunc(m.Caveats, func(c match.Caveat) bool { return c != match.Conditional }):
					out = append(out, doubted)
				default:
					out = append(out, told)
				}
			}
			return out
		}
		seen, failed := map[string]int{}, 0
		for range oddRounds {
			s := Statement{Vendor: maker.vendor, Product: maker.product, DefaultStatus: one([]string{"", "affected", "unaffected", "unknown"})}
			for range 1 + r.IntN(4) {
				s.Versions = append(s.Versions, entry(one([]string{"affected", "affected", "affected", "unaffected", "unknown"})))
			}
			odd := entry(one([]string{"affected", "unaffected", "unknown"}))
			if _, ok := odd.spans(maker.p, s.structured()); ok && odd.Status != "unknown" {
				continue // that's no odd one
			}
			seen[odd.Status]++
			with := s
			with.Versions = slices.Insert(slices.Clone(s.Versions), r.IntN(len(s.Versions)+1), odd)
			before, after := hears(s), hears(with)
			for i, d := range devices {
				if after[i] == told && before[i] != told || after[i] == fine && before[i] != fine {
					if failed++; failed <= 5 {
						a, _ := json.Marshal(s)
						b, _ := json.Marshal(odd)
						t.Errorf("%s is %d, and %d with one more entry (0 is fine, 1 in doubt, 2 told)\n%s\n%s\nwithout: %s\nwith:    %s", d.version, before[i], after[i], a, b, says(Read([]Statement{s})), says(Read([]Statement{with})))
					}
					break
				}
			}
		}
		for _, status := range []string{"affected", "unaffected", "unknown"} {
			if seen[status] < oddRounds/20 {
				t.Errorf("%s: only %d entries were %s and odd", maker.product, seen[status], status)
			}
		}
		if failed > 0 {
			t.Errorf("%s: %d records have more", maker.product, failed)
		}
	}
}
