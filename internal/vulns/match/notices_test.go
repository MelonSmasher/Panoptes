package match_test

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Extreme's notices name other versions than the NVD. What they say counts, and whatever they say nothing about goes on as it was.
func TestWhatExtremeSays(t *testing.T) {
	t.Parallel()
	const (
		of2023 = "2023-43118 2023-43119 2023-43120 2023-43121"
		fips   = "2017-14327:fips 2017-14329:fips 2017-14330:fips 2017-14331:fips"
		open   = " 2023-43118:branches" // the NVD says nothing about it before 22.7, and the notice leaves it open
	)
	records := exosRecords(t)
	for version, want := range map[string]struct{ likely, possible string }{
		"16.2.3.5":            {"2017-14327 2017-14328 2017-14329 2017-14330 2017-14331 2017-14332 2023-43119 2023-43120 2023-43121", open}, // by the NVD
		"16.2.4.5":            {"2023-43119 2023-43120 2023-43121", fips + open},
		"16.2.5.4-patch1-15":  {"2023-43119 2023-43120 2023-43121", fips + open}, // the NVD lists it for 2017-14328
		"22.3.1.4-patch1-3":   {"2017-14327 2017-14328 2017-14329 2017-14330 2017-14331 2017-14332 2023-43119 2023-43120 2023-43121", open},
		"22.3.1.4-patch1-4":   {"2023-43119 2023-43120 2023-43121", fips + open},
		"22.4.1.4":            {"2023-43119 2023-43120 2023-43121", fips + open},
		"22.6.1.4":            {"2023-43119 2023-43120 2023-43121", open},
		"22.7.1.2":            {of2023, ""}, // the NVD says that 22.7 is repaired
		"22.7.5.1-patch1-5":   {of2023, ""},
		"22.7.5.1-patch1-6":   {"", ""},
		"30.7.1.1":            {"", ""}, // neither the notices nor the NVD say anything about it
		"31.3.100.19":         {of2023, ""},
		"31.3.100.20":         {"", ""},           // the NVD has it for 2023-43120
		"31.6.1.3":            {"2023-43120", ""}, // by the NVD
		"31.7.1.4-patch1-50":  {of2023, ""},       // the NVD leaves 2023-43120 out
		"31.7.2.28":           {of2023, ""},       // without any patch, which is older than every one of them
		"31.7.2.28-patch1-34": {of2023, ""},
		"31.7.2.28-patch1-35": {"", ""},
		"32.4.1.5":            {of2023, ""}, // by the NVD
		"32.5.1.5-patch1-4":   {of2023, ""},
		"32.5.1.5-patch1-5":   {"", ""},
		"32.5.1.5-patch1cc-1": {"", "2023-43118:update 2023-43119:update 2023-43120:update 2023-43121:update"},
		// Nobody can tell whether the repair is in there.
		"22.3.1.4-patch1cc-2": {"2023-43119 2023-43120 2023-43121", "2017-14327:update:fips 2017-14328:update 2017-14329:update:fips 2017-14330:update:fips 2017-14331:update:fips 2017-14332:update" + open},
		"33.5.1.6":            {"", ""},
		"33.7.1.6":            {"", ""},
	} {
		var likely, possible []string
		for id, r := range records {
			if !strings.HasPrefix(id, "CVE-2017-") && !strings.HasPrefix(id, "CVE-2023-") {
				continue
			}
			name := cpe.Name{Part: "o", Vendor: cpe.EXOS.Vendor, Product: cpe.EXOS.Name, Version: version}
			s := match.New(match.Service{CPEs: []string{name.String()}})
			m, ok := s.Consider(id, r.Configurations, vendor.Read(r.Affected))
			if !ok {
				continue
			}
			n, noticed := match.NoticeFor(id, m.CPE, r.Configurations)
			if noticed && (m.Source != match.Vendor || n.By != "Extreme" || !strings.HasPrefix(n.Link, "https://")) || !noticed && m.Source != match.NVD {
				t.Errorf("%s, %s: %s says so, and the notice is %+v", version, id, m.Source, n)
			}
			id = strings.TrimPrefix(id, "CVE-")
			if m.Confidence == match.Likely {
				likely = append(likely, id)
				continue
			}
			for _, c := range m.Caveats {
				id += ":" + string(c)
			}
			possible = append(possible, id)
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

// Some records are wrong, and some of what the NVD has is. Each of these is what one of the two says about a CVE, and what the maker's
// notice makes of it. In "without", the notices don't count.
func TestWhatNoticesPutRight(t *testing.T) {
	t.Parallel()
	upTo := func(product, from, before, last string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:" + product + ":*:*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: before, EndIncluding: last}
	}
	just := func(product, version, update string) match.Criterion {
		return match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:" + product + ":" + version + ":" + update + ":*:*:*:*:*:*"}
	}
	says := func(closed bool, criteria ...match.Criterion) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}, Closed: closed}}
	}
	on := func(machine string, criterion match.Criterion) []match.Configuration {
		return []match.Configuration{{Operator: "AND", Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{criterion}},
			{Operator: "OR", Criteria: []match.Criterion{{Criteria: "cpe:2.3:h:" + machine + ":-:*:*:*:*:*:*:*"}}}}}}
	}
	const (
		cstat, workcentre  = "o:lexmark:cstat_firmware", "o:xerox:workcentre_3655_firmware"
		fortios, meraki    = "o:fortinet:fortios", "o:cisco:meraki_mx68_firmware"
		powerpanel         = "a:cyberpower:powerpanel"
		qts, quts          = "o:qnap:qts", "o:qnap:quts_hero"
		no, likely, unsure = "no", "likely", "possible"
	)
	installed := func(last string) []match.Configuration { // the versions to install, as if they were the affected ones
		return says(true, just(workcentre, last, "*"))
	}
	for _, tt := range []struct {
		cve, product, version string
		nvd, record           []match.Configuration
		without, want, by     string
	}{
		// 240.407 instead of 230.407
		{"CVE-2025-1127", cstat, "cstat.230.407", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), likely, likely, ""},
		{"CVE-2025-1127", cstat, "cstat.230.408", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), likely, no, ""},
		{"CVE-2025-1127", cstat, "cstat.230.506", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), likely, no, ""},
		{"CVE-2025-1127", cstat, "cstat.240.100", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), likely, no, ""},
		{"CVE-2025-1127", cstat, "cstat.240.407", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), likely, no, ""},
		{"CVE-2025-1127", cstat, "cstat.240.408", nil, says(true, upTo(cstat, "", "", "cstat.240.407")), no, no, ""},
		// the repaired version as the affected one
		{"CVE-2024-6333", workcentre, "075.060.003.01234", nil, installed("075.060.004.07810"), no, likely, "Xerox"},
		{"CVE-2024-6333", workcentre, "075.060.004.07810", nil, installed("075.060.004.07810"), likely, no, ""},
		{"CVE-2024-6333", workcentre, "073.060.099.09999", nil, installed("075.060.004.07810"), no, no, ""}, // the bulletin doesn't speak about it
		// The record has one version more than the notice, and the NVD goes by the notice.
		{"CVE-2024-21762", fortios, "6.0.17", says(false, upTo(fortios, "6.0.0", "6.0.18", "")), says(true, upTo(fortios, "6.0.0", "", "6.0.18")), likely, likely, ""},
		{"CVE-2024-21762", fortios, "6.0.18", says(false, upTo(fortios, "6.0.0", "6.0.18", "")), says(true, upTo(fortios, "6.0.0", "", "6.0.18")), unsure, no, ""},
		// The NVD leaves versions out, and both end a line that was never repaired.
		{"CVE-2023-36640", fortios, "7.2.3", says(false, just(fortios, "7.2.0", "*")), nil, no, likely, "Fortinet"},
		{"CVE-2023-36640", fortios, "7.2.6", says(false, just(fortios, "7.2.0", "*")), nil, no, no, ""},
		{"CVE-2023-45583", fortios, "7.0.99", says(false, upTo(fortios, "7.0.0", "", "7.0.12")), says(true, upTo(fortios, "7.0.0", "", "7.0.19")), no, likely, "Fortinet"},
		{"CVE-2023-36640", fortios, "6.4.16", says(false, just(fortios, "7.2.0", "*")), nil, no, likely, "Fortinet"},
		// Two lines, and the NVD only knows of one repair.
		{"CVE-2024-20498", meraki, "18.107.11", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, unsure, unsure, ""},
		{"CVE-2024-20498", meraki, "18.107.12", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, unsure, no, ""},
		{"CVE-2024-20509", meraki, "18.107.12", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, unsure, unsure, ""},
		{"CVE-2024-20509", meraki, "18.107.13", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, unsure, no, ""},
		{"CVE-2024-20509", meraki, "18.211.2", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, no, likely, "Cisco"},
		{"CVE-2024-20509", meraki, "18.211.3", on("cisco:meraki_mx68", upTo(meraki, "16.2", "18.211.2", "")), nil, no, no, ""},
		// "before" instead of "up to"
		{"CVE-2024-32053", powerpanel, "4.9.0", says(false, upTo(powerpanel, "", "", "4.9.0")), says(true, upTo(powerpanel, "", "4.9.0", "")), unsure, likely, "CISA"},
		{"CVE-2024-33615", powerpanel, "4.9.0", nil, says(true, upTo(powerpanel, "", "4.9.0", "")), no, likely, "CISA"},
		{"CVE-2024-33615", powerpanel, "4.10.0", nil, says(true, upTo(powerpanel, "", "4.9.0", "")), no, likely, "CISA"}, // 4.10.1 is the first repair
		{"CVE-2024-33615", powerpanel, "4.10.1", nil, says(true, upTo(powerpanel, "", "4.9.0", "")), no, no, ""},
		// the repaired version, without the day that it was built
		{"CVE-2023-39302", qts, "5.1.2.2533", says(false, just(qts, "5.1.2.2533", "build_20230926"), just(qts, "5.1.3.2578", "-")), nil, unsure, unsure, ""},
		{"CVE-2023-39302", qts, "5.1.3.2578", says(false, just(qts, "5.1.2.2533", "build_20230926"), just(qts, "5.1.3.2578", "-")), nil, likely, no, ""},
		{"CVE-2023-39303", quts, "h5.1.3.2578", says(false, just(quts, "h5.1.3.2578", "-")), nil, likely, no, ""},
	} {
		name := "cpe:2.3:" + tt.product + ":" + tt.version + ":*:*:*:*:*:*:*"
		s := match.New(match.Service{CPEs: []string{name}})
		verdict := func(m match.Match, ok bool) string {
			if !ok {
				return no
			}
			return string(m.Confidence)
		}
		if got := verdict(s.Weigh(tt.nvd, tt.record)); got != tt.without {
			t.Errorf("%s for %s %s: without a notice it's %s, want %s", tt.cve, tt.product, tt.version, got, tt.without)
		}
		m, ok := s.Consider(tt.cve, tt.nvd, tt.record)
		if got := verdict(m, ok); got != tt.want {
			t.Errorf("%s for %s %s: %s, want %s", tt.cve, tt.product, tt.version, got, tt.want)
			continue
		}
		if n, _ := match.NoticeFor(tt.cve, name, tt.nvd); n.By != tt.by && ok {
			t.Errorf("%s for %s %s: %q says so, want %q", tt.cve, tt.product, tt.version, n.By, tt.by)
		}
	}
}

// The page tells people to update to where these lines end or begin, so that has to be a version that the maker has repaired.
func TestWhatToUpdateToByANotice(t *testing.T) {
	t.Parallel()
	about := func(product, version, update, from, before, last string) []match.Configuration {
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true,
			Criteria: "cpe:2.3:" + product + ":" + version + ":" + update + ":*:*:*:*:*:*", StartIncluding: from, EndExcluding: before, EndIncluding: last}}}}}}
	}
	const (
		fortios, meraki   = "o:fortinet:fortios", "o:cisco:meraki_mx68_firmware"
		cstat, workcentre = "o:lexmark:cstat_firmware", "o:xerox:workcentre_3655_firmware"
		powerpanel, qts   = "a:cyberpower:powerpanel", "o:qnap:qts"
	)
	mx := []match.Record{
		{CVE: "CVE-2024-20498", NVD: about(meraki, "*", "*", "16.2", "18.211.2", "")},
		{CVE: "CVE-2024-20509", NVD: about(meraki, "*", "*", "16.2", "18.211.2", "")},
	}
	for _, tt := range []struct {
		product, version string
		records          []match.Record
		want             string
	}{
		// 7.0 and older were never repaired, and there is no 7.1.
		{fortios, "7.0.5", []match.Record{{CVE: "CVE-2023-36640", NVD: about(fortios, "7.2.0", "*", "", "", "")}}, "7.2.6"},
		{fortios, "6.4.3", []match.Record{{CVE: "CVE-2023-45583", NVD: about(fortios, "*", "*", "6.4.0", "", "6.4.12")}}, "7.2.6"},
		{powerpanel, "4.8.0", []match.Record{{CVE: "CVE-2024-33615", Vendor: about(powerpanel, "*", "*", "", "4.9.0", "")}}, "4.10.1"},
		{powerpanel, "4.9.0", []match.Record{{CVE: "CVE-2024-33615", Vendor: about(powerpanel, "*", "*", "", "4.9.0", "")}}, "4.10.1"},
		{cstat, "cstat.230.100", []match.Record{{CVE: "CVE-2025-1127", Vendor: about(cstat, "*", "*", "", "", "cstat.240.407")}}, "cstat.230.408"},
		{workcentre, "075.060.003.01234", []match.Record{{CVE: "CVE-2024-6333", Vendor: about(workcentre, "075.060.004.07810", "*", "", "", "")}}, "075.060.004.07810"},
		// Each of the two lines has its repair, and the second CVE one that's later.
		{meraki, "17.10.2", mx, "18.107.13"},
		{meraki, "18.107.5", mx, "18.107.13"},
		{meraki, "18.205", mx, "18.211.3"},
		{qts, "5.1.2.2533", []match.Record{{CVE: "CVE-2023-39302", NVD: about(qts, "5.1.3.2578", "-", "", "", "")}}, "5.1.3.2578"},
	} {
		r := match.RepairOf(match.Service{CPEs: []string{"cpe:2.3:" + tt.product + ":" + tt.version + ":*:*:*:*:*:*:*"}}, tt.records)
		if r.Version != tt.want || r.Later {
			t.Errorf("%s %s: %+v, want %s", tt.product, tt.version, r, tt.want)
		}
	}
}

// What the list says gives other matches as soon as somebody changes it, and only Rules has every device compared again.
func TestNoticesGoWithTheRules(t *testing.T) {
	t.Parallel()
	b := strings.Builder{}
	b.WriteString(match.NoticesThatCount())
	records := exosRecords(t)
	for _, version := range strings.Fields(`15.7.4.2 16.1.3.6-patch1-12 16.2.3.5 16.2.4.5 16.2.5.4-patch1-15 22.3.1.4-patch1-3 22.3.1.4-patch1-4 22.3.1.4-patch1cc-2 22.4.1.4 22.6.1.4
		22.7.1.2 22.7.5.1-patch1-5 22.7.5.1-patch1-6 30.1.1.4 30.7.1.1 31.3.100.19 31.3.100.20 31.6.1.3 31.7.1.4 31.7.2.28-patch1-34 31.7.2.28-patch1-35 32.4.1.5 32.5.1.5-patch1-4
		32.5.1.5-patch1-5 32.5.1.5-patch1cc-1 32.7.2.19 33.1.1.31 33.1.100.133-patch1-8 33.1.100.133-patch1-9 33.7.1.6`) {
		name := cpe.Name{Part: "o", Vendor: cpe.EXOS.Vendor, Product: cpe.EXOS.Name, Version: version}
		s := match.New(match.Service{CPEs: []string{name.String()}})
		for _, id := range slices.Sorted(maps.Keys(records)) {
			if m, ok := s.Consider(id, records[id].Configurations, vendor.Read(records[id].Affected)); ok {
				fmt.Fprintf(&b, "%s %s\n", id, match.Summary(m))
			}
		}
	}
	match.SameRules(t, "notices", b.String())
}

// What somebody should update to goes by the notices as well. By the NVD, 31.7.2 repairs those of 2023, and by Extreme's it doesn't.
func TestWhatToUpdateASwitchTo(t *testing.T) {
	t.Parallel()
	of2017, of2023, all := []match.Record{}, []match.Record{}, []match.Record{}
	for id, r := range exosRecords(t) {
		record := match.Record{CVE: id, NVD: r.Configurations, Vendor: vendor.Read(r.Affected)}
		all = append(all, record)
		switch {
		case strings.HasPrefix(id, "CVE-2017-"):
			of2017 = append(of2017, record)
		case strings.HasPrefix(id, "CVE-2023-"):
			of2023 = append(of2023, record)
		}
	}
	exos := func(last, exactly string) match.Record {
		c := match.Criterion{Vulnerable: true, Criteria: "cpe:2.3:o:extremenetworks:exos:*:*:*:*:*:*:*:*", EndIncluding: last}
		if exactly != "" {
			c.Criteria = "cpe:2.3:o:extremenetworks:exos:" + exactly + ":*:*:*:*:*:*"
		}
		return match.Record{NVD: []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{c}}}}}}
	}
	for _, tt := range []struct {
		version string
		records []match.Record
		want    string
	}{
		{"31.7.2.28", of2023, "31.7.2.28-patch1-35"},
		{"31.7.1.4", of2023, "31.7.2.28-patch1-35"},
		{"31.3.100.19", of2023, "31.3.100.20"},
		{"22.6.1.4", of2023, "22.7.5.1-patch1-6"},
		{"32.5.1.5-patch1-4", of2023, "32.5.1.5-patch1-5"},
		// In 16.2.4, four of these are only repaired with FIPS mode on. No newer version turns that on.
		{"16.2.3.5", of2017, "later than 16.2.3"},
		// Two of 2026 go further.
		{"31.7.2.28", all, "31.7.4"},
		{"22.6.1.4", all, "22.7.5.1-patch1-6"},
		{"16.2.5.4-patch1-20", all, "22.7.5.1-patch1-6"},
		{"30.1.1.4", all, "later than 30.1.1"}, // the NVD calls it 30.1
		{"32.4.1.5", all, "32.7.4.15-patch1-11"},
		{"33.1.1.31", all, "33.1.100-patch1-9"},
		{"33.6.1.7", all, "33.7.1-patch1-11"},
		// The last one that has it, which records write without its build.
		{"31.7.1.4", []match.Record{exos("31.7.1", "")}, "later than 31.7.1"},
		{"31.7.1.4-patch1-50", []match.Record{exos("", "31.7.1:*")}, "later than 31.7.1"},
		{"31.7.1.4", []match.Record{exos("31.7.1", ""), exos("", "31.7.2:*")}, "later than 31.7.2"},
		{"22.6.1.4-patch1-1", []match.Record{exos("", "22.6.1:patch1-1")}, "later than 22.6.1-patch1-1"},
		{"22.6.1.4-patch1-1", []match.Record{exos("", "22.6.1:patch1-1"), exos("", "22.6.1:patch1-2")}, "later than 22.6.1-patch1-2"},
	} {
		itself, ok := match.Runs(match.Machine{System: "exos", Version: tt.version})
		if !ok {
			t.Fatalf("%s can't be read", tt.version)
		}
		r := match.RepairOf(itself.Service(), tt.records)
		got := r.Version
		if r.Later {
			got = "later than " + got
		}
		if got != tt.want {
			t.Errorf("%s with %d records: %q, want %q", tt.version, len(tt.records), got, tt.want)
		}
	}
}

// A notice is about its own product, whatever has a version like that. The hardware is another matter, too.
func TestANoticeIsForItsProduct(t *testing.T) {
	t.Parallel()
	const affected = "31.7.1.4"
	for name, want := range map[string]bool{
		"cpe:2.3:o:extremenetworks:exos:" + affected + ":*:*:*:*:*:*:*":       true,
		"cpe:2.3:o:extremenetworks:extremexos:" + affected + ":*:*:*:*:*:*:*": true, // the NVD's other name for it
		"cpe:2.3:a:f5:nginx:" + affected + ":*:*:*:*:*:*:*":                   false,
		"cpe:2.3:o:extremenetworks:iq_engine:" + affected + ":*:*:*:*:*:*:*":  false,
		"cpe:2.3:h:extremenetworks:exos:" + affected + ":*:*:*:*:*:*:*":       false,
		"cpe:2.3:o:extremenetworks:exos:*:*:*:*:*:*:*:*":                      false,
	} {
		m, ok := match.New(match.Service{CPEs: []string{name}}).Consider("CVE-2023-43118", nil, nil)
		if _, noticed := match.NoticeFor("CVE-2023-43118", name, nil); ok != want || noticed != want {
			t.Errorf("%s: %t, %t, %+v; want %t", name, ok, noticed, m, want)
		}
	}
}

func TestNoticesAreRead(t *testing.T) {
	t.Parallel()
	const good = "CVE-2023-1001 | extremenetworks:exos | affected | 31.7 | 31.7.2 | Extreme | https://example.com/1"
	if err := match.ParseNotices("# a remark\n\n" + good); err != nil {
		t.Error(err)
	}
	next := strings.NewReplacer("31.7 ", "31.7.2 ", "31.7.2 ", "31.7.3 ")
	if err := match.ParseNotices(good + "\n" + next.Replace(good)); err != nil {
		t.Errorf("one after the other: %v", err)
	}
	if err := match.ParseNotices(good + "\n" + strings.Replace(good, "31.7 ", "31.7.1 ", 1)); err == nil {
		t.Error("two lines about the same version are read")
	}
	if err := match.ParseNotices(good + "\n" + strings.Replace(good, "1001", "1002", 1)); err != nil {
		t.Errorf("another CVE: %v", err)
	}
	several := strings.NewReplacer("CVE-2023-1001", "CVE-2023-1002  CVE-2023-1003", "extremenetworks:exos", "fortinet:fortios extremenetworks:exos").Replace(good)
	if err := match.ParseNotices(good + "\n" + several); err != nil {
		t.Errorf("several in one line: %v", err)
	}
	for _, one := range []string{"1002", "1003"} {
		if err := match.ParseNotices(several + "\n" + strings.Replace(good, "1001", one, 1)); err == nil {
			t.Errorf("CVE-2023-%s is read twice about the same version", one)
		}
	}
	if err := match.ParseNotices(good + " | swapped"); err != nil {
		t.Errorf("one that ends by itself: %v", err)
	}
	for what, line := range map[string]string{"another mark": good + " | wrong", "an empty one": good + " | ", "a mark and more": good + " | swapped | swapped", "one that can't end": strings.Replace(good, "affected", "open", 1) + " | swapped"} {
		if err := match.ParseNotices(line); err == nil {
			t.Errorf("%s is read", what)
		}
	}
	for _, change := range [][2]string{
		{"CVE-2023-1001", "CVE-2023-1"}, {"CVE-2023-1001", "CVE 2023-1001"}, {"CVE-2023-1001", "CVE-2023-1001, CVE-2023-1002"}, {"CVE-2023-1001", "CVE-2023-1001 CVE-2023-1001"},
		{"extremenetworks:exos", "extremenetworks:exos fortinet"}, {"31.7.2 ", "31.x "}, {"31.7.2 ", "31.7.2-p1-8 "}, {"31.7.2 ", "31.7.2patch "},
		{"affected", "maybe"}, {"https://", "http://"}, {"| Extreme ", ""}, {"Extreme", ""}, {":exos", ""}, {":exos", ":extremexos"}, {"31.7 ", "31.8 "}, {"31.7.2", ""},
	} {
		if err := match.ParseNotices(strings.Replace(good, change[0], change[1], 1)); err == nil {
			t.Errorf("it's read with %q instead of %q", change[1], change[0])
		}
	}
}
