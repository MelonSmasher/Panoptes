package match_test

import (
	"encoding/json"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// A device says the first two numbers of its release and the build. The rest is known from the build.
func TestWhichDSMItIs(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		is   match.Machine
		want string
	}{
		"the third number is missing": {match.Machine{System: "dsm", Firmware: "7.2-69057"}, "7.2.1-69057"},
		"there is none":               {match.Machine{System: "dsm", Firmware: "7.2-64570"}, "7.2-64570"},
		"all of it":                   {match.Machine{System: "dsm", Firmware: "7.1.1-42962-7"}, "7.1.1-42962-7"},
		"a build that nobody knows":   {match.Machine{System: "dsm", Firmware: "7.2-70000"}, "7.2-70000"},
		"a build of another release":  {match.Machine{System: "dsm", Firmware: "7.1-69057"}, "7.1-69057"},
		"without a build":             {match.Machine{System: "dsm", Firmware: "7.2.1"}, ""},
		"another system":              {match.Machine{System: "linux", Firmware: "7.2-69057"}, ""},
		"a router":                    {match.Machine{Maker: "Synology", Firmware: "7.2-69057"}, ""},
	} {
		it, ok := match.Runs(tt.is)
		if it.Version != tt.want || ok != (tt.want != "") || ok && (!it.ByFirmware || it.Product != "Synology DSM") {
			t.Errorf("%s: %+v, want %q", name, it, tt.want)
		}
	}
}

// The NVD often has one end for all of DSM, and Synology has one for each release. The numbers of the updates are made up.
func TestDSM(t *testing.T) {
	t.Parallel()
	nvd := []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{
		{Vulnerable: true, Criteria: "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*", EndExcluding: "7.2.1-69057-2"},
	}}}}}
	var s vendor.Statement
	if err := json.Unmarshal([]byte(`{"vendor":"Synology","product":"DiskStation Manager (DSM)","defaultStatus":"affected","versions":[
		{"version":"7.1","lessThan":"7.1.1-42962-7","status":"affected"},{"version":"7.2","lessThan":"7.2-64570-4","status":"affected"},{"version":"7.2.1","lessThan":"7.2.1-69057-2","status":"affected"},
		{"version":"0","lessThan":"7.1","status":"unknown"}]}`), &s); err != nil {
		t.Fatal(err)
	}
	synology := vendor.Read([]vendor.Statement{s})
	const likely, possible, no = "likely", "possible", ""
	for _, tt := range []struct{ firmware, byNVD, bySynology, byBoth string }{
		{"7.2-69057", possible, possible, possible}, // which update it has, nobody knows
		{"7.2-69057-1", likely, likely, likely},
		{"7.2-69057-2", no, no, no},
		{"7.2-64561", possible, likely, likely},
		{"7.2-64570-4", possible, no, possible}, // repaired, by Synology, and the NVD says nothing about this release
		{"7.1-42962", possible, possible, possible},
		{"7.1-42962-6", possible, likely, likely},
		{"7.1-42661", possible, likely, likely}, // it was never repaired by itself
		{"7.0-42218", possible, no, possible},
		{"7.2-72806", no, no, no},
		{"7.4-90080", no, no, no},
	} {
		it, ok := match.Runs(match.Machine{System: "dsm", Firmware: tt.firmware})
		if !ok {
			t.Fatalf("%s can't be compared", tt.firmware)
		}
		software := match.New(it.Service())
		for by, x := range map[string]struct {
			nvd, vendor []match.Configuration
			want        string
		}{"the NVD": {nvd, nil, tt.byNVD}, "Synology": {nil, synology, tt.bySynology}, "both": {nvd, synology, tt.byBoth}} {
			m, ok := software.Weigh(x.nvd, x.vendor)
			if got := string(m.Confidence); got != x.want || ok != (x.want != "") {
				t.Errorf("DSM %s by %s: %q %v, want %q", tt.firmware, by, got, m.Caveats, x.want)
			}
		}
	}

	// The update belongs to what somebody should have.
	records := []match.Record{{CVE: "CVE-2020-0001", NVD: nvd, Vendor: synology}}
	for firmware, want := range map[string]string{"7.2-69057": "7.2.1-69057-2", "7.2-64561": "7.2-64570-4", "7.1-42661": "7.1.1-42962-7"} {
		it, _ := match.Runs(match.Machine{System: "dsm", Firmware: firmware})
		if r := match.RepairOf(it.Service(), records); r.Version != want || r.Later {
			t.Errorf("DSM %s should get %+v, want %s", firmware, r, want)
		}
	}
}

// Nobody has to tell Panoptes of a new release. Its build is higher than all that came before, and the first record that names it says
// which release it is. 7.4.2, 7.5 and their builds are made up.
func TestNewReleaseOfDSM(t *testing.T) {
	t.Parallel()
	const likely, possible, no = "likely", "possible", ""
	const every = "cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*"
	within := func(from, before string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: every, StartIncluding: from, EndExcluding: before}
	}
	one := func(version, update string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:synology:diskstation_manager:" + version + ":" + update + ":*:*:*:*:*:*"}
	}
	of := func(criteria ...match.Criterion) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}}}
	}
	for name, tt := range map[string]struct {
		firmware string
		says     []match.Configuration
		want     string
	}{
		"repaired in the release before":        {"7.4-95001", of(within("7.4.1", "7.4.1-90080-2")), no},
		"and for all older ones":                {"7.4-95001", of(within("", "7.4.1-90080-2")), no},
		"a record names its build":              {"7.4-95001", of(within("7.4.1", "7.4.1-90080-9"), within("7.4.2", "7.4.2-95001-3")), possible},
		"and it says the update":                {"7.4-95001-2", of(within("7.4.1", "7.4.1-90080-9"), within("7.4.2", "7.4.2-95001-3")), likely},
		"and has the repair":                    {"7.4-95001-3", of(within("7.4.1", "7.4.1-90080-9"), within("7.4.2", "7.4.2-95001-3")), no},
		"repaired side by side":                 {"7.4-95001-3", of(within("7.4.2", "7.4.2-95001-3"), within("", "7.5-96000-1")), no},
		"only the next release was repaired":    {"7.4-95001", of(within("", "7.5-96000-1")), possible},
		"only the next release has it":          {"7.4-95001", of(within("7.5", "7.5-96000-1")), no},
		"it began with a release that's nobody": {"7.4-95001", of(within("7.4.2", "7.4.3-95100-1")), possible},
		"it ends with one":                      {"7.4-95001", of(within("", "7.4.2")), possible},
		"it ended before all of 7.4":            {"7.4-95001", of(within("", "7.4")), no},
		"up to a release":                       {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4.1"}), possible},
		"up to the release before":              {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4"}), no},
		"up to one that's nobody":               {"7.4-95001", of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4.2"}), possible},
		"up to a build":                         {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4.1-90080"}), possible},
		"up to the build before":                {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4-90075"}), no},
		"after a release":                       {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, StartExcluding: "7.4.1", EndExcluding: "7.4.1-90080-2"}), possible},
		"the NVD's other ways to write":         {"7.4-90080", of(match.Criterion{Vulnerable: true, Criteria: every, StartIncluding: "7.4_90075", EndExcluding: "7.4.1-90080.2"}), possible},
		"exactly this build":                    {"7.4-95001", of(one("7.4.2-95001", "*")), likely},
		"an update of it":                       {"7.4-95001", of(one("7.4.2-95001", "update_1")), possible},
		"exactly another build":                 {"7.4-95001", of(one("7.4.1-90080", "*")), no},
		"exactly a release":                     {"7.4-95001", of(one("7.4.2", "*")), possible},
		"a release that's known":                {"7.4-90080", of(one("7.4.2", "*")), no},
		"and the right one":                     {"7.4-90080", of(one("7.4.1", "*")), likely},
		"the build is where the update belongs": {"7.4-90080", of(one("7.4.1", "90080")), likely},
	} {
		it, ok := match.Runs(match.Machine{System: "dsm", Firmware: tt.firmware})
		if !ok {
			t.Fatalf("%s can't be compared", tt.firmware)
		}
		for by, x := range map[string][2][]match.Configuration{"the NVD": {tt.says, nil}, "Synology": {nil, tt.says}} {
			m, ok := match.New(it.Service()).Weigh(x[0], x[1])
			if got := string(m.Confidence); got != tt.want || ok != (tt.want != no) {
				t.Errorf("%s, by %s: %q %v, want %q", name, by, got, m.Caveats, tt.want)
			}
		}
	}

	// What it should have is never older than what it has.
	records := []match.Record{
		{CVE: "CVE-2020-0001", NVD: of(within("", "7.4.1-90080-2"))}, {CVE: "CVE-2020-0002", Vendor: of(within("7.4.1", "7.4.1-90080-9"), within("7.4.2", "7.4.2-95001-3"))},
		{CVE: "CVE-2020-0003", Vendor: of(within("7.5", "7.5-96000-1"))}, {CVE: "CVE-2020-0004", NVD: of(match.Criterion{Vulnerable: true, Criteria: every, EndIncluding: "7.4_90075"})},
	}
	for firmware, want := range map[string]match.Repair{
		"7.4-95001": {Version: "7.4.2-95001-3"}, "7.4-90080": {Version: "7.4.1-90080-9"}, "7.5-96000": {Version: "7.5-96000-1"}, "7.5-97000": {},
		// Whether 7.4 has what was repaired in 7.4.1 is only possible, so that doesn't rule out the first version after 7.4-90075.
		"7.3-81180": {Version: "7.4_90075", Later: true},
	} {
		it, _ := match.Runs(match.Machine{System: "dsm", Firmware: firmware})
		if r := match.RepairOf(it.Service(), records); r != want {
			t.Errorf("DSM %s should get %+v, want %+v", firmware, r, want)
		}
	}
}
