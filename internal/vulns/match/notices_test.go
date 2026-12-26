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
			n, noticed := match.NoticeFor(id, m.CPE)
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
		name, ok := match.Runs("exos", tt.version)
		if !ok {
			t.Fatalf("%s can't be read", tt.version)
		}
		r := match.RepairOf(name, "", tt.records)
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
		if _, noticed := match.NoticeFor("CVE-2023-43118", name); ok != want || noticed != want {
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
	for _, change := range [][2]string{
		{"CVE-2023-1001", "CVE-2023-1"}, {"CVE-2023-1001", "CVE 2023-1001"}, {"31.7.2 ", "31.x "}, {"31.7.2 ", "31.7.2-p1-8 "}, {"31.7.2 ", "31.7.2patch "},
		{"affected", "maybe"}, {"https://", "http://"}, {"| Extreme ", ""}, {"Extreme", ""}, {":exos", ""}, {":exos", ":extremexos"}, {"31.7 ", "31.8 "}, {"31.7.2", ""},
	} {
		if err := match.ParseNotices(strings.Replace(good, change[0], change[1], 1)); err == nil {
			t.Errorf("it's read with %q instead of %q", change[1], change[0])
		}
	}
}
