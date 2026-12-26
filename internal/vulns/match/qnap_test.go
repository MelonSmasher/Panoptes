package match_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// QTS and QuTS hero have the same releases with other builds, so nothing is compared before it's known which of them runs.
func TestWhichSystemOfQNAPs(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		is                 match.Machine
		product, want, cpe string
	}{
		"QTS":                     {match.Machine{System: "qts", Version: "9.1.4.7596"}, "QTS", "9.1.4.7596", "cpe:2.3:o:qnap:qts:9.1.4.7596:*:*:*:*:*:*:*"},
		"QuTS hero":               {match.Machine{System: "quts-hero", Version: "h9.1.4.7596"}, "QuTS hero", "h9.1.4.7596", "cpe:2.3:o:qnap:quts_hero:h9.1.4.7596:*:*:*:*:*:*:*"},
		"without its letter":      {match.Machine{System: "quts-hero", Version: "9.1.4.7596"}, "QuTS hero", "h9.1.4.7596", "cpe:2.3:o:qnap:quts_hero:h9.1.4.7596:*:*:*:*:*:*:*"},
		"with the day":            {match.Machine{System: "qts", Version: "9.1.4.7596-20200101"}, "QTS", "9.1.4.7596", "cpe:2.3:o:qnap:qts:9.1.4.7596:*:*:*:*:*:*:*"},
		"the day and no build":    {match.Machine{System: "qts", Version: "9.1.4-20200101"}, "QTS", "9.1.4", "cpe:2.3:o:qnap:qts:9.1.4:*:*:*:*:*:*:*"},
		"a letter that's wrong":   {match.Machine{System: "qts", Version: "h9.1.4.7596"}, "", "", ""},
		"nobody knows which":      {match.Machine{Maker: "QNAP", Firmware: "9.1.4-20200101"}, "", "", ""},
		"no version":              {match.Machine{System: "qts"}, "", "", ""},
		"something else entirely": {match.Machine{System: "qts", Version: "9.1.4.75961"}, "", "", ""},
	} {
		it, ok := match.Runs(tt.is)
		if it.Product != tt.product || it.Version != tt.want || it.CPE != tt.cpe || ok != (tt.want != "") {
			t.Errorf("%s: %+v, want %s %s", name, it, tt.product, tt.want)
		}
	}
}

// The NVD lists each build, and has the repaired one as well, without its day. QNAP says where each branch is repaired. All versions from
// 9.1 on are made up.
func TestQNAP(t *testing.T) {
	t.Parallel()
	one := func(product, version, update string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:qnap:" + product + ":" + version + ":" + update + ":*:*:*:*:*:*"}
	}
	within := func(product, from, before, last string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:qnap:" + product + ":*:*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: before, EndIncluding: last}
	}
	of := func(criteria ...match.Criterion) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}}}
	}
	const qts, hero = "qts", "quts_hero"
	builds := of(one(qts, "9.1.2.7533", "build_20200926"), one(qts, "9.1.3.7578", "-"), one(hero, "h9.1.2.7534", "build_20200927"), one(hero, "h9.1.3.7578", "-"))
	var s vendor.Statement
	if err := json.Unmarshal([]byte(`{"vendor":"QNAP Systems Inc.","product":"QTS","defaultStatus":"unaffected","versions":[
		{"version":"9.1.x","lessThan":"9.1.3.7578 build 20201110","status":"affected","versionType":"custom"},{"version":"9.2.x","lessThan":"9.2.0.7737 build 20210417","status":"affected","versionType":"custom"}]}`), &s); err != nil {
		t.Fatal(err)
	}
	qnap := vendor.Read([]vendor.Statement{s})
	var later vendor.Statement
	if err := json.Unmarshal([]byte(`{"vendor":"QNAP Systems Inc.","product":"QTS","defaultStatus":"unaffected","versions":[
		{"version":"9.1.x","lessThan":"9.2.0.7737 build 20210417","status":"affected","versionType":"custom"},{"version":"9.0.x","status":"unaffected"}]}`), &later); err != nil {
		t.Fatal(err)
	}
	never := vendor.Read([]vendor.Statement{later}) // 9.1 was never repaired by itself
	later.Versions = []vendor.Version{{Version: "9.x", LessThan: "QTS 9.2.0.7851 build 20210808", Status: "affected", Type: "custom"}}
	all := vendor.Read([]vendor.Statement{later})
	const likely, possible, no = "likely", "possible", ""
	for name, tt := range map[string]struct {
		system, version string
		nvd, vendor     []match.Configuration
		want            string
	}{
		"a build with its day":                {"qts", "9.1.2.7533", builds, nil, likely},
		"the repaired one, without a day":     {"qts", "9.1.3.7578", builds, nil, no},
		"QuTS hero":                           {"quts-hero", "h9.1.2.7534", builds, nil, likely},
		"QuTS hero, repaired":                 {"quts-hero", "h9.1.3.7578", builds, nil, no},
		"the other system's build":            {"quts-hero", "h9.1.2.7533", builds, nil, no},
		"only the release":                    {"qts", "9.1.2", builds, nil, possible},
		"only the repaired one's":             {"qts", "9.1.3", builds, nil, no},
		"none of them has a day":              {"qts", "9.1.3.7578", of(one(qts, "9.1.2.7533", "-"), one(qts, "9.1.3.7578", "-")), nil, likely},
		"without a day, where a range ends":   {"qts", "9.1.3.7578", of(within(qts, "9.1.0", "9.1.3.7578", ""), one(qts, "9.1.3.7578", "-")), nil, no},
		"by QNAP":                             {"qts", "9.1.2.7533", nil, qnap, likely},
		"by QNAP, repaired":                   {"qts", "9.1.3.7578", nil, qnap, no},
		"by QNAP, a newer release":            {"qts", "9.1.4.7596", nil, qnap, no},
		"by QNAP, a build that nobody lists":  {"qts", "9.1.3.7577", nil, qnap, likely},
		"by QNAP, the branch after":           {"qts", "9.2.0.7700", nil, qnap, likely},
		"by QNAP, only the release":           {"qts", "9.1.3", nil, qnap, possible},
		"by QNAP, a branch it doesn't name":   {"qts", "9.0.1.7000", nil, qnap, no},
		"both":                                {"qts", "9.1.2.7533", builds, qnap, likely},
		"both, repaired":                      {"qts", "9.1.3.7578", builds, qnap, no},
		"one end for all branches":            {"qts", "4.3.6.2441", of(within(qts, "", "4.4.3.1421", "")), nil, possible},
		"one end, and it's of this branch":    {"qts", "4.4.1.1101", of(within(qts, "", "4.4.3.1421", "")), nil, likely},
		"each branch has one":                 {"qts", "4.3.6.2441", of(within(qts, "", "4.4.3.1421", ""), within(qts, "4.3.6", "4.3.6.1333", "")), nil, no},
		"the end without the letter":          {"quts-hero", "h4.5.0.1400", of(within(hero, "", "4.5.1.1472", "")), nil, likely},
		"a release, and nobody says a build":  {"qts", "4.3.3.0378", of(one(qts, "4.3.3", "*")), nil, possible},
		"another release":                     {"qts", "4.3.4.0435", of(one(qts, "4.3.3", "*")), nil, no},
		"up to a release":                     {"qts", "4.3.3.0378", of(within(qts, "", "", "4.3.3")), nil, possible},
		"up to the release before":            {"qts", "4.3.4.0435", of(within(qts, "4.3.3", "", "4.3.3")), nil, no},
		"a test version":                      {"qts", "4.3.4.0358", of(one(qts, "4.3.4.0358", "beta1")), nil, likely},
		"the test version of another build":   {"qts", "4.3.4.0370", of(one(qts, "4.3.4.0358", "beta1")), nil, no},
		"without a day, before one that has":  {"qts", "9.1.2.7533", of(one(qts, "9.1.2.7533", "-"), one(qts, "9.1.3.7577", "build_20201109")), nil, likely},
		"without a day, in another branch":    {"qts", "9.2.0.7700", of(one(qts, "9.1.2.7533", "build_20200926"), one(qts, "9.2.0.7700", "-")), nil, likely},
		"repaired in the next branch":         {"qts", "9.1.9.7954", nil, never, likely},
		"the NVD, across a branch":            {"qts", "9.1.9.7954", of(within(qts, "9.0.0", "9.2.0.7851", "")), nil, possible},
		"all that begin with 9":               {"qts", "9.1.9.7954", nil, all, likely},
		"both say so":                         {"qts", "9.1.9.7954", of(within(qts, "9.0.0", "9.2.0.7851", "")), all, likely},
		"the first of them":                   {"qts", "9.0.1.7400", nil, all, likely},
		"the one with the repair":             {"qts", "9.2.0.7851", nil, all, no},
		"it doesn't begin with 9":             {"qts", "4.5.4.2627", nil, all, no},
		"in the next branch":                  {"qts", "9.2.0.7737", nil, never, no},
		"in the branch before":                {"qts", "9.0.1.7400", nil, never, no},
		"4.2.6 has no numbers for its builds": {"qts", "4.2.6", of(one(qts, "4.2.6", "build_20170517")), nil, possible},
	} {
		it, ok := match.Runs(match.Machine{System: tt.system, Version: tt.version})
		if !ok {
			t.Fatalf("%s: it can't be compared", name)
		}
		m, ok := match.New(it.Service()).Weigh(tt.nvd, tt.vendor)
		if got := string(m.Confidence); got != tt.want || ok != (tt.want != no) {
			t.Errorf("%s: %q %v, want %q", name, got, m.Caveats, tt.want)
		}
	}

	// What it should have is the repaired build of its branch.
	records := []match.Record{{CVE: "CVE-2020-0001", NVD: builds, Vendor: qnap}, {CVE: "CVE-2020-0002", NVD: of(within(qts, "9.2.0", "9.2.1.7930", ""))}}
	for version, want := range map[string]string{"9.1.2.7533": "9.1.3.7578", "9.1.3.7578": "9.2.1.7930", "9.2.0.7700": "9.2.1.7930", "9.2.1.7930": ""} {
		it, _ := match.Runs(match.Machine{System: "qts", Version: version})
		if r := match.RepairOf(it.Service(), records); r.Version != want || r.Later {
			t.Errorf("QTS %s should get %+v, want %q", version, r, want)
		}
	}
	// If something in its branch is only repaired in the next one, the last build of the branch isn't enough.
	it, _ := match.Runs(match.Machine{System: "qts", Version: "9.1.2.7533"})
	if r := match.RepairOf(it.Service(), append(records, match.Record{CVE: "CVE-2020-0003", Vendor: never})); r.Version != "9.2.1.7930" || r.Later {
		t.Errorf("QTS 9.1.2.7533 should get %+v, want 9.2.1.7930", r)
	}
	it, _ = match.Runs(match.Machine{System: "quts-hero", Version: "h9.1.2.7534"})
	if r := match.RepairOf(it.Service(), records[:1]); r.Version != "h9.1.2.7534" || !r.Later {
		t.Errorf("QuTS hero should get %+v, want one after h9.1.2.7534", r)
	}
}

// QNAP goes on with a branch for some years. Once it has stopped, there's nothing about it in the records any more, and its last build
// looks like the healthiest of all.
func TestBranchesThatHaveEnded(t *testing.T) {
	t.Parallel()
	const some = 12 // records of each kind, a few more than it takes
	var records []match.Record
	add := func(times int, build int, ranges ...[2]string) {
		for range times {
			build++ // one a day, in all branches
			s := vendor.Statement{Vendor: "QNAP Systems Inc.", Product: "QTS", DefaultStatus: "unaffected"}
			hero := vendor.Statement{Vendor: s.Vendor, Product: "QuTS hero", DefaultStatus: s.DefaultStatus}
			for _, r := range ranges {
				s.Versions = append(s.Versions, vendor.Version{Version: r[0], LessThan: fmt.Sprintf("%s.%d build 20200101", r[1], build), Status: "affected", Type: "custom"})
				hero.Versions = append(hero.Versions, vendor.Version{Version: "h" + r[0], LessThan: fmt.Sprintf("h%s.%d build 20200101", r[1], build), Status: "affected", Type: "custom"})
			}
			records = append(records, match.Record{CVE: fmt.Sprintf("CVE-2020-%04d", len(records)+1), Vendor: vendor.Read([]vendor.Statement{s, hero})})
		}
	}
	oldest := func(system, version string) string {
		it, ok := match.Runs(match.Machine{System: system, Version: version})
		if !ok {
			t.Fatalf("%s can't be compared", version)
		}
		return match.RepairOf(it.Service(), records).Counted
	}
	add(some, 7100, [2]string{"9.0.x", "9.0.4"}, [2]string{"9.1.x", "9.1.2"})
	add(some-3, 7200, [2]string{"9.1.x", "9.1.3"}, [2]string{"9.2.x", "9.2.0"})
	if got := oldest("qts", "9.0.4.7112"); got != "" {
		t.Errorf("after nine records without it, 9.0 is said to have ended before %s", got)
	}
	add(some, 7300, [2]string{"9.1.x", "9.1.4"}, [2]string{"9.2.x", "9.2.1"})
	add(some, 7400, [2]string{"9.2.x", "9.2.2"}, [2]string{"9.3.x", "9.3.0"})
	add(3, 7500, [2]string{"9.3.x", "9.3.1"})
	for version, want := range map[string]string{
		"9.0.4.7112": "9.2", "9.1.4.7312": "9.2", "9.2.2.7412": "", "9.3.1.7503": "", "9.4.0.7600": "", // the newest one, and nobody has found anything yet
		"4.4.3.1421": "9.2", // there's no record about it at all
	} {
		if got := oldest("qts", version); got != want {
			t.Errorf("QTS %s: QNAP looks at versions from %q on, want %q", version, got, want)
		}
	}
	if got := oldest("quts-hero", "h9.1.4.7312"); got != "h9.2" {
		t.Errorf("QuTS hero h9.1: %q, want h9.2", got)
	}
	for name, want := range map[string]bool{
		"cpe:2.3:o:qnap:qts:9.1.4.7312:*:*:*:*:*:*:*": true, "cpe:2.3:o:qnap:quts_hero:h9.1.4.7312:*:*:*:*:*:*:*": true,
		"cpe:2.3:o:synology:diskstation_manager:7.2-64570:*:*:*:*:*:*:*": false, "QTS": false,
	} {
		if got := match.BranchesEnd(name); got != want {
			t.Errorf("%s has branches that end: %t, want %t", name, got, want)
		}
	}
}
