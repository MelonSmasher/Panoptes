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

type esxiRecord struct {
	Configurations []match.Configuration `json:"configurations"`
	Affected       []vendor.Statement    `json:"affected"`
}

// esxiRecords are CVEs about ESXi as they were in December 2026, with everybody's statements: VMware's, and what CISA has added. Of the NVD's
// configurations, there's only what's about ESXi.
func esxiRecords(t *testing.T) map[string]esxiRecord {
	t.Helper()
	var records map[string]esxiRecord
	read(t, "esxi.json", &records)
	if len(records) != 13 {
		t.Fatalf("there are %d records, want 13", len(records))
	}
	return records
}

func esxi(version string) match.Service {
	it, _ := match.Runs(match.Machine{System: "esxi", Version: version})
	return it.Service()
}

// onESXi weighs a CVE for a version of ESXi, and returns how sure it is with its caveats.
func onESXi(version string, nvd, by []match.Configuration) string {
	m, ok := match.New(esxi(version)).Weigh(nvd, by)
	if !ok {
		return ""
	}
	out := string(m.Confidence)
	for _, c := range m.Caveats {
		out += " " + string(c)
	}
	return out
}

// What's likely, and behind a "?" what's only possible, was worked out by hand from VMware's builds.
func TestESXiRecords(t *testing.T) {
	t.Parallel()
	const (
		since2024 = "2024-22252 2024-22273 2024-37085 2025-22224 2025-41226 2025-41236" // as VMware has them for 7.0
		in2026    = "2026-41709 2026-123910 2026-123914"
	)
	records := esxiRecords(t)
	for version, want := range map[string]string{
		"8.0.3-build-26100000": "", // newer than all of them
		"8.0.3-build-25926933": "",
		"8.0.3-build-24859861": in2026,
		"8.0.3-build-24784735": in2026,
		"8.0.3-build-24585383": "2025-41226 2025-41236 " + in2026,
		"8.0.3-build-24590000": "2025-41226 2025-41236 " + in2026, // nobody has listed this one, and it comes before the repair
		"8.0.3-build-24022510": "2025-22224 2025-41226 2025-41236 " + in2026,
		// Update 2 gets some repairs of its own. Where VMware only names one for update 3, nobody knows what later builds of update 2 have.
		"8.0.2-build-24789317": in2026 + " ? 2024-37085:older_line 2025-41226:older_line",
		"8.0.2-build-24585300": "2025-41226 2025-41236 " + in2026 + " ? 2024-37085:older_line",
		"8.0.2-build-22380479": since2024 + " " + in2026,
		// VMware only names a build of update 2 for one of them, and the NVD leaves 1d out.
		"8.0.1-build-23299997": "2024-37085 2025-22224 2025-41226 2025-41236 " + in2026 + " ? 2024-22273:disputed",
		"8.0.0-build-24118393": "2025-22224 2025-41226 2025-41236 " + in2026 + " ? 2024-22252:older_line 2024-22273:older_line 2024-37085:older_line",
		"8.0.0-build-20513097": since2024 + " " + in2026,
		// VMware won't repair one of them in 7.0.
		"7.0.3-build-24784741": "2024-37085",
		"7.0.3-build-19193900": since2024,
		"7.0.2-build-17867351": since2024,
		"7.0.1-build-19324898": since2024,
		"7.0.1-build-17325551": since2024,
		"7.0.1-build-17168206": "2021-21974 " + since2024,
		"7.0.0-build-16324942": "2020-3992 2020-4004 2021-21974 " + since2024, // the NVD calls it by the number of its package
		"7.0.0-build-16321839": "2020-3992 2020-4004 2021-21974 " + since2024,
		// Before that, there are only the NVD's lists of patches. They have the month of the repair in them, too. CISA says of one CVE that it's
		// in everything before 8.0 Update 2b, and nobody else says anything about 6.x there.
		"6.7.0-build-20497097": "2023-29552 ? 2024-22252:older_line+disputed",
		"6.7.0-build-17499825": "2023-29552 ? 2021-21974:update 2024-22252:older_line+disputed",
		"6.7.0-build-17167734": "2021-21974 2023-29552 ? 2024-22252:older_line+disputed",
		"6.7.0-build-13006603": "2020-3992 2020-4004 2021-21974 2023-29552 ? 2024-22252:older_line+disputed",
		"6.7.0-build-8169922":  "2020-3992 2020-4004 2021-21974 2023-29552 ? 2024-22252:older_line+disputed",
		"6.5.0-build-17477841": "2023-29552 ? 2021-21974:update 2024-22252:older_line+disputed",
		"6.5.0-build-17167537": "2021-21974 2023-29552 ? 2020-4004:update 2024-22252:older_line+disputed",
		"6.0.0-build-3620759":  "2023-29552 ? 2024-22252:older_line+disputed",
		"9.0.0-build-24755229": in2026,
		"9.0.2-build-25148076": in2026,
		"9.0.2-build-25595025": "2026-123910 2026-123914",
		"9.0.2-build-25953133": "2026-123914", // there's no repair for 9.0 yet
		"9.1.0-build-25370933": "2026-123910 2026-123914",
		"9.1.2-build-25946735": "",
	} {
		var likely, possible []string
		for id, r := range records {
			id = strings.TrimPrefix(id, "CVE-")
			switch how, why, _ := strings.Cut(onESXi(version, r.Configurations, vendor.Read(r.Affected)), " "); how {
			case "likely":
				likely = append(likely, id)
			case "possible":
				possible = append(possible, id+":"+strings.ReplaceAll(why, " ", "+"))
			}
		}
		sure, unsure, _ := strings.Cut(want, "?")
		for what, pair := range map[string][2][]string{"likely": {likely, strings.Fields(sure)}, "possible": {possible, strings.Fields(unsure)}} {
			slices.Sort(pair[0])
			slices.Sort(pair[1])
			if !slices.Equal(pair[0], pair[1]) {
				t.Errorf("%s: %s are %v, want %v", version, what, pair[0], pair[1])
			}
		}
	}
}

// The NVD's lists alone, as it has them for a CVE of which VMware's own statement can't be read.
func TestESXiListed(t *testing.T) {
	t.Parallel()
	records := esxiRecords(t)
	for _, tt := range []struct{ cve, version, want string }{
		{"CVE-2024-22252", "8.0.2-22380479", "likely"},
		{"CVE-2024-22252", "8.0.2-23305545", ""},
		{"CVE-2024-22252", "8.0.0-21493926", "likely"},
		{"CVE-2024-22252", "8.0.0-24118393", ""},
		{"CVE-2024-22252", "7.0.3-18825058", "likely"}, // the NVD has left out update 3a, and has 3c
		{"CVE-2025-22224", "8.0.3-24414501", "likely"},
		{"CVE-2025-22224", "8.0.3-24500000", "possible update"}, // something between 3c and 3d
		{"CVE-2025-22224", "8.0.3-24585383", ""},
		{"CVE-2025-22224", "8.0.2-24585300", ""},
		{"CVE-2026-41709", "8.0.0-24814147", "likely"},
		{"CVE-2026-41709", "8.0.3-25429389", ""},
		{"CVE-2026-41709", "9.0.2-25148076", "likely"},
		{"CVE-2026-41709", "9.0.2-25595025", ""},
		{"CVE-2024-37085", "7.0.3-24784741", "likely"},
	} {
		if got := onESXi(tt.version, records[tt.cve].Configurations, nil); got != tt.want {
			t.Errorf("%s on %s is %q, want %q", tt.cve, tt.version, got, tt.want)
		}
	}
	for _, tt := range []struct{ version, listed, want string }{
		{"8.0.0-20513097", "8.0:*", "likely"}, {"8.0.3-24585383", "8.0:*", "likely"}, {"8.0.3-24585383", "7.0:*", ""},
		{"6.7.0-20497097", "6.7:*", "possible update"},
		{"9.0.2-25595025", "9.0:*", "likely"}, {"9.0.0-24755229", "9.0.1.0:*", "likely"}, {"9.0.2-25148076", "9.0.1.0:*", ""},
		{"9.0.2-25148076", "9.0.2.0900:*", "possible update"}, {"9.0.1-24957456", "9.0.2.0900:*", "likely"}, // the list doesn't have that one
		{"9.1.0-25370933", "9.1.0:*", "likely"}, {"9.1.1-25714478", "9.1.0:*", ""}, {"9.0.0-24755229", "9.0.0.0:*", "likely"},
		{"8.0.0-25191479", "8.0:g", "likely"}, {"8.0.0-24814147", "8.0:g", "likely"},
		{"7.0.0-16321839", "7.0.0:1.20.16321839", "likely"}, {"7.0.0-15843807", "7.0.0:1.20.16321839", "likely"}, {"7.0.1-16850804", "7.0.0:1.20.16321839", ""}, {"7.0.0-16324942", "7.0.0:1.20.99999999", ""},
		{"8.0.0-20513097", "8.0:-", "likely"}, {"8.0.0-20842819", "8.0:-", ""}, {"8.0.0-20513097", "8.0:beta", ""},
		{"8.0.2-22380479", "8.0:update_3", "likely"}, {"8.0.2-24585300", "8.0:update_3", ""}, {"8.0.2-24585300", "8.0:update_9z", "likely"},
		{"8.0.3-24585383", "8.0:update_3z", "likely"}, {"8.0.4-26900000", "8.0:update_4", "possible update"}, {"8.0.4-26900000", "8.0:update_3m", ""},
		{"6.7.0-17499825", "6.7:update_1", ""}, {"6.7.0-17499825", "6.7:a", ""}, {"6.7.0-17499825", "6.7:-", ""}, {"6.7.0-8169922", "6.7:-", "likely"},
		{"6.0.0-3620759", "6.0:600-201807001", "possible update"}, {"6.0.0-3620759", "6.5:650-201807001", ""},
		{"8.0.3-24585383", "-:*", "possible unspecific"}, {"8.0.3-24585383", "*:*", "possible every_version"},
	} {
		c := match.Criterion{Vulnerable: true, Criteria: fmt.Sprintf("cpe:2.3:o:vmware:vsphere_esxi:%s:*:*:*:*:*:*", tt.listed)}
		if got := onESXi(tt.version, []match.Configuration{{Nodes: []match.Node{{Criteria: []match.Criterion{c}}}}}, nil); got != tt.want {
			t.Errorf("%s with %s listed is %q, want %q", tt.version, tt.listed, got, tt.want)
		}
	}
}

func TestESXiRanges(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ version, from, last, before, want string }{
		{"6.7.0-17499825", "", "", "7.0", "likely"}, {"7.0.0-15843807", "", "", "7.0", ""}, {"7.0.3-24784741", "", "7.0", "", "likely"},
		{"8.0.0-20513097", "", "7.0", "", ""}, {"8.0.0-20513097", "8.0", "", "", "likely"}, {"7.0.3-24784741", "8.0", "", "", ""},
		{"8.0.2-22380479", "", "", "8.0.3", "likely"}, {"8.0.3-24022510", "", "", "8.0.3", ""}, {"8.0.3-24022510", "", "8.0.3", "", "possible update"},
		{"9.0.2-25148076", "9.0.0", "", "9.0.2.0100", "likely"}, {"9.0.2-25595025", "9.0.0", "", "9.0.2.0100", ""}, {"9.0.2-25595025", "9.0.0", "9.0.2.0100", "", "likely"},
		{"9.0.2-25148076", "9.0.0", "", "9.0.2.0900", "possible update"}, {"8.0.3-24585383", "8.0", "", "9.0.2.0100", "possible older_line"},
		{"8.0.3-24585383", "8.0", "8.0.3-24585383", "", "likely"}, {"8.0.3-24585383", "8.0.3-24585383", "", "8.0.3-24784735", "likely"},
		{"8.0.2-22380479", "8.0.3", "", "", ""}, {"9.0.2-25148076", "9.0.2.0100", "", "", ""}, {"9.0.2-25595025", "9.0.2.0100", "", "", "likely"},
		{"8.0.3-24414501", "8.0.3-24585383", "", "8.0.3-24784735", ""}, {"8.0.3-24585383", "", "", "next", "possible other_numbers"},
		{"8.0.2-22380479", "some", "", "8.0.3", "possible other_numbers"}, {"8.0.3-24022510", "some", "", "8.0.3", ""},
		{"9.0.2-25595025", "9", "", "10", "likely"}, {"8.0.3-24585383", "9", "", "10", ""}, {"8.0.3-24585383", "8", "", "9", "likely"},
	} {
		c := match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:vmware:esxi:*:*:*:*:*:*:*:*", StartIncluding: tt.from, EndIncluding: tt.last, EndExcluding: tt.before}
		if got := onESXi(tt.version, []match.Configuration{{Nodes: []match.Node{{Criteria: []match.Criterion{c}}}}}, nil); got != tt.want {
			t.Errorf("%s from %q up to %q, before %q is %q, want %q", tt.version, tt.from, tt.last, tt.before, got, tt.want)
		}
	}
}

// Several can say something about a CVE, and each can leave out something else.
func TestESXiStatements(t *testing.T) {
	t.Parallel()
	const vmware, cisa = `{"vendor":"n/a","product":"VMware ESXi","defaultStatus":"unaffected","versions":[%s]}`, `{"vendor":"vmware","product":"esxi","defaultStatus":"unknown","versions":[%s]}`
	before := func(from, build string) string {
		return fmt.Sprintf(`{"version":%q,"lessThan":%q,"status":"affected","versionType":"custom"}`, from, build)
	}
	listed := func(names ...string) (c []match.Configuration) {
		var n match.Node
		for _, one := range names {
			n.Criteria = append(n.Criteria, match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:vmware:esxi:" + one + ":*:*:*:*:*:*"})
		}
		return []match.Configuration{{Nodes: []match.Node{n}}}
	}
	both, of70, from0 := before("8.0", "ESXi80U2sb-23305545")+","+before("7.0", "ESXi70U3p-23307199"), before("7.0", "ESXi70U3p-23307199"), before("0", "esxi80u2sb-23305545")
	typo := before("8.0", "ESXi80U2d-24585300") + "," + before("8.0", "ESXi80U3d build 24585383")
	for name, tt := range map[string]struct {
		version    string
		statements []string
		nvd        []match.Configuration
		want       string
	}{
		"CISA begins at 0, VMware knows better":       {"7.0.3-24784741", []string{fmt.Sprintf(vmware, both), fmt.Sprintf(cisa, from0)}, nil, ""},
		"in one statement":                            {"7.0.3-24784741", []string{fmt.Sprintf(cisa, from0+","+of70)}, nil, ""},
		"it isn't repaired":                           {"7.0.3-21930508", []string{fmt.Sprintf(vmware, both), fmt.Sprintf(cisa, from0)}, nil, "likely"},
		"nobody has said anything about 6.7":          {"6.7.0-20497097", []string{fmt.Sprintf(vmware, both), fmt.Sprintf(cisa, from0)}, nil, "possible older_line"},
		"nor has the NVD":                             {"6.7.0-20497097", []string{fmt.Sprintf(vmware, both), fmt.Sprintf(cisa, from0)}, listed("7.0:-"), "possible older_line disputed"},
		"one line can't be read, the NVD lists it":    {"8.0.3-25205845", []string{fmt.Sprintf(vmware, typo)}, listed("8.0:update_3i"), "likely"},
		"one line can't be read, the NVD doesn't":     {"8.0.3-24585383", []string{fmt.Sprintf(vmware, typo)}, listed("8.0:update_3c"), ""},
		"only a newer update, and the NVD agrees":     {"8.0.1-22088125", []string{fmt.Sprintf(vmware, both)}, listed("8.0:update_1c"), "likely"},
		"only a newer update, and the NVD doesn't":    {"8.0.1-23299997", []string{fmt.Sprintf(vmware, both)}, listed("8.0:update_1c"), "possible disputed"},
		"only a newer update, nobody else has looked": {"8.0.1-23299997", []string{fmt.Sprintf(vmware, both)}, nil, "likely"},
		"its own line, and the NVD has forgotten it":  {"8.0.2-22380479", []string{fmt.Sprintf(vmware, both)}, listed("8.0:update_1c"), "likely"},
	} {
		var statements []vendor.Statement
		if err := json.Unmarshal([]byte("["+strings.Join(tt.statements, ",")+"]"), &statements); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := onESXi(tt.version, tt.nvd, vendor.Read(statements)); got != tt.want {
			t.Errorf("%s: %s is %q, want %q", name, tt.version, got, tt.want)
		}
	}
}

func TestRunsESXi(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]string{
		"8.0.3-build-24585383": "cpe:2.3:o:vmware:esxi:8.0.3-24585383:*:*:*:*:*:*:*",
		"9.0.2-build-25595025": "cpe:2.3:o:vmware:esxi:9.0.2-25595025:*:*:*:*:*:*:*",
		"8.0.3":                "", // nobody can tell what's repaired in that
		"":                     "",
	} {
		if got, ok := match.Runs(match.Machine{System: "esxi", Version: version, Maker: "Example"}); got.CPE != want || ok != (want != "") || ok && got.Product != "VMware ESXi" || got.ByFirmware {
			t.Errorf("%q is %+v, %t; want %q", version, got, ok, want)
		}
	}
	if got, ok := match.Runs(match.Machine{System: "linux", Version: "8.0.3-build-24585383"}); ok {
		t.Errorf("another system is %+v", got)
	}
}

// Whoever updates gets the build that repairs all of it, and is never told to go back to an older line.
func TestRepairOfESXi(t *testing.T) {
	t.Parallel()
	records := esxiRecords(t)
	for _, tt := range []struct {
		version, cves string
		onlyNVD       bool
		want          string
	}{
		{"8.0.2-22380479", "2025-22224", false, "8.0.2-24585300"},
		{"8.0.3-24022510", "2025-22224", false, "8.0.3-24585383"}, // update 2 has a build with a lower number
		{"8.0.2-22380479", "2024-22252 2024-37085", false, "8.0.3-24022510"},
		{"8.0.2-24585300", "2025-41226 2025-41236", false, "8.0.3-24784735"},
		{"8.0.2-22380479", "2025-41226 2025-22224", false, "8.0.3-24659227"}, // and not the last one of update 2, which may not have it
		{"8.0.3-24022510", "2025-22224", true, "later than 8.0.3-24414501"},
		{"8.0.1-23299997", "all", false, "8.0.3-25926933"},
		{"7.0.3-24784741", "all", false, "8.0.3-25926933"},
		{"9.0.0-24755229", "all", false, "9.1.2.0-25946735"},
		{"6.7.0-20497097", "2023-29552", false, "7.0.0-15843807"},
		{"9.0.1-24957456", "2026-41709", true, "9.0.2-25595025"},
	} {
		ids := strings.Fields(tt.cves)
		if tt.cves == "all" {
			for id := range records {
				ids = append(ids, strings.TrimPrefix(id, "CVE-"))
			}
			ids = ids[1:]
		}
		var list []match.Record
		for _, id := range ids {
			r, ok := records["CVE-"+id]
			if !ok {
				t.Fatalf("there's no %s", id)
			}
			one := match.Record{CVE: "CVE-" + id, NVD: r.Configurations}
			if !tt.onlyNVD {
				one.Vendor = vendor.Read(r.Affected)
			}
			list = append(list, one)
		}
		got := match.RepairOf(esxi(tt.version), list)
		text := got.Version
		if got.Later {
			text = "later than " + text
		}
		if text != tt.want || got.Counted != "" {
			t.Errorf("for %s, %s are repaired in %q (%+v), want %q", tt.version, tt.cves, text, got, tt.want)
		}
	}
}

// Nothing is in the list twice. That each release is newer than the one before, reading it makes sure of.
func TestESXiReleases(t *testing.T) {
	t.Parallel()
	for release, list := range match.ESXiReleases {
		names := map[string]bool{}
		for _, one := range list {
			if names[one] {
				t.Errorf("%s has %q twice", release, one)
			}
			names[one] = true
		}
		if v, ok := cpe.ReadESXi(release); !ok || v.Text != release || len(list) < 5 {
			t.Errorf("%q has %d releases", release, len(list))
		}
	}
}
