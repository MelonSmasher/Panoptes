package match_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// exosRecords are the CVEs about EXOS as the NVD had them in December 2026, but for two: one is about ExtremeWare XOS, before
// it had this name, and for the other one nobody but CISA has named a version, under a name that nothing else has.
func exosRecords(t *testing.T) map[string]struct {
	Configurations []match.Configuration `json:"configurations"`
	Affected       []vendor.Statement    `json:"affected"`
} {
	t.Helper()
	var records map[string]struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	read(t, "exos.json", &records)
	if len(records) != 16 {
		t.Fatalf("there are %d records, want 16", len(records))
	}
	return records
}

// onEXOS weighs a CVE for a version of EXOS, and returns how sure it is with its caveats.
func onEXOS(version string, nvd, by []match.Configuration) string {
	name := cpe.Name{Part: "o", Vendor: cpe.EXOS.Vendor, Product: cpe.EXOS.Name, Version: version}
	m, ok := match.New(match.Service{CPEs: []string{name.String()}}).Weigh(nvd, by)
	if !ok {
		return ""
	}
	out := string(m.Confidence)
	for _, c := range m.Caveats {
		out += " " + string(c)
	}
	return out
}

func TestEXOSRecords(t *testing.T) {
	t.Parallel()
	const (
		of2017  = "2017-14327 2017-14328 2017-14329 2017-14330 2017-14331 2017-14332"
		before  = "2020-18305 2023-43119 2023-43120 2023-43121 2024-27453" // before 22.7
		of2026  = "2026-8169 2026-8170"
		nowhere = "2013-7309:unspecific"
		older   = " 2026-8169:branches 2026-8170:branches" // the maker doesn't say what became of older lines
	)
	records := exosRecords(t)
	for version, want := range map[string]struct{ likely, possible string }{
		// Each release that the NVD lists is there without its build, and some with their patches.
		"15.7.1.4":            {strings.Replace(of2017, "2017-14327 ", "", 1) + " " + before, nowhere + older},                                                              // that one starts with 16.1.2
		"15.7.4.2":            {before, nowhere + older + " 2017-14328:unspecific 2017-14329:unspecific 2017-14330:unspecific 2017-14331:unspecific 2017-14332:unspecific"}, // they say 15.7, and nothing else about it
		"16.1.3.6-patch1-11":  {of2017 + " " + before, nowhere + older},
		"16.1.3.6-patch1-12":  {strings.Replace(of2017, "2017-14328 ", "", 1) + " " + before, nowhere + older},
		"16.2.4.5-patch1-8":   {of2017 + " " + before, nowhere + older},
		"16.2.5.4-patch1-15":  {"2017-14328 " + before, nowhere + older},
		"16.2.5.4-patch1-16":  {before, nowhere + older},
		"22.4.1.4":            {of2017 + " " + before, nowhere + older}, // the NVD only says 22.4
		"22.5.1.7-patch1-9":   {"2017-14328 " + before, nowhere + older},
		"22.6.1.4-patch1-2":   {"2017-14328 " + before, nowhere + older},
		"22.7.1.2":            {"", nowhere + older},
		"30.1.1.4":            {"2020-18305", nowhere + older},
		"30.2.1.8":            {"", nowhere + older},
		"31.6.1.3":            {"2023-43120", nowhere + older},
		"31.7.1.4":            {"2023-43118 2023-43119 2023-43121 " + of2026, nowhere},
		"31.7.1.4-patch1-50":  {"2023-43118 2023-43119 2023-43121 " + of2026, nowhere},
		"31.7.2.28":           {of2026, nowhere},
		"31.7.4.1":            {"", nowhere},
		"32.5.1.4":            {"2023-43118 2023-43119 2023-43120 2023-43121 " + of2026 + " 2026-105440", nowhere},
		"32.5.1.5":            {of2026 + " 2026-105440", nowhere},
		"32.7.4.14":           {of2026 + " 2026-105440", nowhere},
		"32.7.4.15":           {"2026-105440", nowhere},
		"32.7.4.15-patch1-10": {"2026-105440", nowhere},
		"32.7.4.15-patch1-11": {"", nowhere},
		// The record's text says 33.1.100.133-patch1-9, and its range 33.1.100-patch1-9.
		"33.1.1.31":              {of2026 + " 2026-105440", nowhere},
		"33.1.100.133":           {"2026-105440", nowhere},
		"33.1.100.133-patch1-8":  {"2026-105440", nowhere},
		"33.1.100.133-patch1-9":  {"", nowhere},
		"33.1.100.133-patch1-10": {"", nowhere},
		// The maker leaves these out of the last one, and says that whatever it doesn't name isn't affected.
		"33.2.1.12":           {of2026, nowhere},
		"33.6.1.9-patch1-3":   {of2026, nowhere},
		"33.7.1.6":            {"2026-105440", nowhere},
		"33.7.1.6-patch1-11":  {"", nowhere},
		"33.7.1.6-patch2-1":   {"", nowhere + " 2026-105440:branches"}, // nobody says what's in another line of patches
		"33.7.1.6-patch1cc-2": {"", nowhere + " 2026-105440:update"},
		"33.7.2.1-patch1cc-2": {"", nowhere},
		// However the patch is joined to the numbers, and whatever it's called.
		"33.7.1.6patch1-5":   {"2026-105440", nowhere},
		"33.7.1.6patch1-11":  {"", nowhere},
		"33.1.100.133-p1-8":  {"", nowhere + " 2026-105440:update"},
		"33.1.100.133-p1-11": {"", nowhere + " 2026-105440:update"}, // nobody can tell
		"33.1.99.1-p1-8":     {of2026 + " 2026-105440", nowhere},    // but not next to a bound, where it doesn't matter
	} {
		var likely, possible []string
		for id, r := range records {
			id = strings.TrimPrefix(id, "CVE-")
			switch how, why, _ := strings.Cut(onEXOS(version, r.Configurations, vendor.Read(r.Affected)), " "); how {
			case "likely":
				likely = append(likely, id)
			case "possible":
				possible = append(possible, id+":"+strings.ReplaceAll(why, " ", "+"))
			}
		}
		for what, pair := range map[string][2][]string{"likely": {likely, strings.Fields(want.likely)}, "possible": {possible, strings.Fields(want.possible)}} {
			slices.Sort(pair[0])
			slices.Sort(pair[1])
			if !slices.Equal(pair[0], pair[1]) {
				t.Errorf("%s: %s are %v, want %v", version, what, pair[0], pair[1])
			}
		}
	}
}

func TestRuns(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ system, version, want string }{ // the others have tests of their own
		{"exos", "30.7.1.1", "cpe:2.3:o:extremenetworks:exos:30.7.1.1:*:*:*:*:*:*:*"},
		{"exos", "30.7.1.1-patch1-9", "cpe:2.3:o:extremenetworks:exos:30.7.1.1:patch1-9:*:*:*:*:*:*"},
		{"exos", "", ""}, {"exos", "lab-build", ""}, {"exos", "30", ""}, {"exos", "30.7.1.1\x00", ""},
		{"windows", "11 23H2", ""}, {"debian", "12", ""}, {"", "1.0", ""},
	} {
		if got, ok := match.Runs(match.Machine{System: tt.system, Version: tt.version, Maker: "Example", Firmware: tt.version}); got.CPE != tt.want || ok != (tt.want != "") || got.ByFirmware {
			t.Errorf("%s %q is %+v, %t; want %q", tt.system, tt.version, got, ok, tt.want)
		}
	}
}

// Whoever writes a range can leave out the build, or the patches.
func TestEXOSRanges(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ version, bounds, want string }{
		{"30.7.1.1", `"versionEndIncluding":"30.7.1"`, "likely"},
		{"30.7.1.1", `"versionEndIncluding":"30.7.1.1"`, "likely"},
		{"30.7.1.2", `"versionEndIncluding":"30.7.1.1"`, ""},
		{"30.7.1.1-patch1-4", `"versionEndIncluding":"30.7.1"`, "possible update"}, // some mean the patches too
		{"30.7.1.1-patch1-4", `"versionEndIncluding":"30.7.1-patch1-4"`, "likely"},
		{"30.7.1.1-patch1-5", `"versionEndIncluding":"30.7.1-patch1-4"`, ""},
		{"30.7.2.1", `"versionEndIncluding":"30.7.1"`, ""},
		{"30.7.1.1-patch1-4", `"versionStartIncluding":"30.7.1-patch1-4","versionEndExcluding":"30.7.2"`, "likely"},
		{"30.7.1.1-patch1-3", `"versionStartIncluding":"30.7.1-patch1-4","versionEndExcluding":"30.7.2"`, ""},
		{"30.7.1.1-patch2-3", `"versionStartIncluding":"30.7.1-patch1-4","versionEndExcluding":"30.7.2"`, "possible branches"},
		{"30.7.1.1-patch2-3", `"versionEndExcluding":"30.7.2-patch1-4"`, "likely"},
		{"30.7.1.1-patch1cc-1", `"versionEndExcluding":"30.7.2"`, "likely"}, // whatever is in it, it comes before that
		{"30.7.1.1-patch1cc-1", `"versionEndExcluding":"30.7.1"`, ""},
		{"30.7.1.1-beta", `"versionEndExcluding":"30.7.1-patch1-4"`, "possible update"},
	} {
		var c match.Configuration
		if err := json.Unmarshal([]byte(`{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:o:extremenetworks:extremexos:*:*:*:*:*:*:*:*",`+tt.bounds+`}]}]}`), &c); err != nil {
			t.Fatal(err)
		}
		if got := onEXOS(tt.version, []match.Configuration{c}, nil); got != tt.want {
			t.Errorf("%s with %s is %q, want %q", tt.version, tt.bounds, got, tt.want)
		}
	}
	for _, tt := range []struct{ version, listed, want string }{
		{"30.7.1.1", "30.7", "likely"}, {"30.7.2.1", "30.7", "possible unspecific"}, {"30.7.2.1", "30.7 30.7.3", ""}, {"30.7.2.1", "30.7 30.6.1", "possible unspecific"}, {"30.7.1.1", "30.7.1.2", ""}, {"30.7.1.1-patch1-2", "30.7.1:patch1-2", "likely"},
		{"30.7.1.1", "30.7.1:-", "likely"}, {"30.7.1.1-patch1-2", "30.7.1:-", ""}, {"30.7.1.1-patch1cc-2", "30.7.1:patch1cc-2", "likely"},
		{"30.7.1.1", "30.7.*", "likely"}, {"30.8.1.1", "30.7.*", ""},
	} {
		var node match.Node
		for _, listed := range strings.Fields(tt.listed) {
			if !strings.Contains(listed, ":") {
				listed += ":*"
			}
			node.Criteria = append(node.Criteria, match.Criterion{Vulnerable: true, Criteria: fmt.Sprintf("cpe:2.3:o:extremenetworks:exos:%s:*:*:*:*:*:*", listed)})
		}
		c := match.Configuration{Nodes: []match.Node{node}}
		if got := onEXOS(tt.version, []match.Configuration{c}, nil); got != tt.want {
			t.Errorf("%s with %s listed is %q, want %q", tt.version, tt.listed, got, tt.want)
		}
	}
}
