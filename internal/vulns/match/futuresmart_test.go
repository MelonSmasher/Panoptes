package match_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// The records are HP's of the NVD, as they were in December 2026, with what they say about the M507, M528 and M577.
func TestFutureSmart(t *testing.T) {
	t.Parallel()
	var records map[string][]match.Configuration
	read(t, "futuresmart.json", &records)
	for _, tt := range []struct{ model, firmware, want string }{
		// Line 5. An M528 is one of seven product numbers, and two of them were repaired earlier.
		{"LaserJet MFP M528", "2507252_046123", "2024-0407 2025-26507 2025-26508"},
		{"LaserJet MFP M528", "2507252_046124", "2025-26507 2025-26508"},
		{"LaserJet MFP M528", "2508125_000005", "2025-26507 2025-26508"},
		{"LaserJet MFP M528", "2508125_000006", "2025-26507?model 2025-26508?model"},
		{"LaserJet MFP M528", "2508402_000074", "2025-26507?model 2025-26508?model"},
		{"LaserJet MFP M528", "2508402_000075", ""},
		{"Color LaserJet FlowMFP M577", "2508402_000115", "2025-26507 2025-26508"},
		{"Color LaserJet FlowMFP M577", "2508402_000116", ""},
		{"LaserJet M507", "2508402_000086", "2025-26507 2025-26508"},
		// Line 4, which the newer records say nothing about: HP only names the repair in line 5.
		{"LaserJet MFP M528", "2410028_055003", "2019-18914 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line 2021-3662 2021-39237 2021-39238 2023-5113?older_line"},
		{"LaserJet MFP M528", "2410028_055004", "2024-0407?older_line 2025-26507?older_line 2025-26508?older_line 2021-3662 2021-39237 2021-39238 2023-5113?older_line"},
		{"LaserJet MFP M528", "2408071_000189", "2019-6334 2019-18914 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line 2021-3662 2021-39237 2021-39238 2023-5113?older_line"},
		// Line 3. Where a record names it, that decides, whatever it says about line 4.
		{"Color LaserJet MFP M577", "2309025_582092", "2019-18914 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line 2021-39237 2021-39238 2023-5113?older_line"},
		{"Color LaserJet MFP M577", "2309025_582093", "2024-0407?older_line 2025-26507?older_line 2025-26508?older_line 2021-39237 2021-39238 2023-5113?older_line"},
		// These records name releases: before 5.3 and 5.7, 4.11.2.1, and 3.9.8. A printer says a revision, and HP has both.
		{"LaserJet MFP M528", "2502507_000001", "2021-3662 2021-3821 2021-39237 2021-39238 2023-5113 2024-0407 2025-26507 2025-26508"}, // 5.2.0.2
		{"LaserJet MFP M528", "2503212_999999", "2021-3662 2021-3821 2021-39237 2021-39238 2023-5113 2024-0407 2025-26507 2025-26508"},
		{"LaserJet MFP M528", "2503213_000000", "2023-5113 2024-0407 2025-26507 2025-26508"},                                                                             // 5.3
		{"LaserJet MFP M528", "2506649_000001", "2023-5113 2024-0407 2025-26507 2025-26508"},                                                                             // 5.6.0.2
		{"LaserJet MFP M528", "2507050_000001", "2024-0407 2025-26507 2025-26508"},                                                                                       // 5.7
		{"LaserJet MFP M528", "2411114_000001", "2021-3662 2021-39237 2021-39238 2023-5113?older_line 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line"}, // 4.11.0.2
		{"LaserJet MFP M528", "2411177_063714", "2023-5113?older_line 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line"},                                 // 4.11.2.1
		{"Color LaserJet MFP M577", "2309046_000001", "2021-39237 2021-39238 2023-5113?older_line 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line"},     // 3.9.7
		{"Color LaserJet MFP M577", "2309055_000001", "2023-5113?older_line 2024-0407?older_line 2025-26507?older_line 2025-26508?older_line"},                           // 3.9.8
		// Nobody knows which one it is.
		{"LaserJet MFP M999", "2507252_046123", "2024-0407?system 2025-26507?system 2025-26508?system"},
		{"", "2508402_000200", ""},
		// Another printer.
		{"Color LaserJet M750", "2507252_046123", ""},
	} {
		it, ok := match.Runs(match.Machine{Maker: "HP", Model: tt.model, Firmware: tt.firmware, ModelIsSure: true})
		if !ok || !it.ByFirmware || it.Product != "HP FutureSmart "+tt.firmware[1:2] || it.Version != tt.firmware {
			t.Fatalf("%s runs %+v, %t", tt.firmware, it, ok)
		}
		s := match.New(match.Service{CPEs: []string{it.CPE}, Models: it.Models})
		var got []string
		for id, configurations := range records {
			if m, ok := s.Consider(id, configurations, nil); ok {
				one := strings.TrimPrefix(id, "CVE-")
				for _, c := range m.Caveats {
					one += "?" + string(c)
				}
				if (m.Confidence == match.Likely) == strings.Contains(one, "?") {
					t.Errorf("%s: %s is %s with %v", tt.firmware, id, m.Confidence, m.Caveats)
				}
				got = append(got, one)
			}
		}
		want := strings.Fields(tt.want)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s with %s has %v, want %v", tt.model, tt.firmware, got, want)
		}
	}

	for _, m := range []match.Machine{
		{Maker: "HP", Firmware: "002_2539E", ModelIsSure: true}, {Maker: "HP", Firmware: "20240813"}, {Maker: "HP", Firmware: "2601001_000001"}, {Maker: "HP"},
		{Maker: "Example", Firmware: "2508402_000116"}, {Firmware: "2508402_000116"},
	} {
		if it, ok := match.Runs(m); ok {
			t.Errorf("%+v runs %+v", m, it)
		}
	}
	if it, _ := match.Runs(match.Machine{Maker: "HP", Model: "LaserJet MFP M528", Firmware: "2508402_000116"}); len(it.Models) != 0 {
		t.Errorf("a model that's only probable is taken for sure: %v", it.Models)
	}
}

// By HP, only 5.6 has this one, and only with IPsec on. The NVD has every older version.
func TestWhatHPSays(t *testing.T) {
	t.Parallel()
	var all map[string][]match.Configuration
	read(t, "futuresmart.json", &all)
	const cve = "CVE-2023-1707"
	for _, tt := range []struct {
		model, firmware string
		nvd, want       match.Confidence
	}{
		{"Color LaserJet 5700", "2505192_000001", match.Likely, ""},             // 5.5
		{"Color LaserJet 5700", "2505701_000001", match.Likely, ""},             // 5.5.0.3
		{"Color LaserJet 5700", "2506116_000001", match.Likely, match.Possible}, // 5.6
		{"Color LaserJet 5700", "2506421_000001", match.Likely, match.Possible}, // 5.6.0.1
		{"Color LaserJet 5700", "2506649_000001", "", ""},                       // 5.6.0.2
		{"LaserJet M507", "2506116_000001", "", ""},                             // the NVD doesn't name this one
	} {
		it, ok := match.Runs(match.Machine{Maker: "HP", Model: tt.model, Firmware: tt.firmware, ModelIsSure: true})
		if !ok || len(it.Models) == 0 {
			t.Fatalf("%s runs %+v", tt.model, it)
		}
		s := match.New(it.Service())
		if m, ok := s.Weigh(all[cve], nil); m.Confidence != tt.nvd || ok != (tt.nvd != "") {
			t.Errorf("%s with %s by the NVD: %+v, want %q", tt.model, tt.firmware, m, tt.nvd)
		}
		m, ok := s.Consider(cve, all[cve], nil)
		if m.Confidence != tt.want || ok != (tt.want != "") || ok && (m.Source != match.Vendor || !slices.Equal(m.Caveats, []match.Caveat{match.Conditional})) {
			t.Errorf("%s with %s: %+v, want %q", tt.model, tt.firmware, m, tt.want)
		}
		if n, noticed := match.NoticeFor(cve, it.CPE, all[cve]); ok && (!noticed || n.By != "HP" || n.Affected()) {
			t.Errorf("%s with %s: the notice is %+v, %t", tt.model, tt.firmware, n, noticed)
		}
	}
}

// Each model has firmware of its own, by the last six digits. So what repairs another one is no advice.
func TestWhatToUpdateAPrinterTo(t *testing.T) {
	t.Parallel()
	var all map[string][]match.Configuration
	read(t, "futuresmart.json", &all)
	on := func(line, before string, numbers ...string) match.Configuration {
		c := match.Configuration{Operator: "AND", Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{{
			Vulnerable: true, Criteria: "cpe:2.3:o:hp:futuresmart_" + line + ":*:*:*:*:*:*:*:*", EndExcluding: before,
		}}}, {Operator: "OR"}}}
		for _, n := range numbers {
			c.Nodes[1].Criteria = append(c.Nodes[1].Criteria, match.Criterion{Criteria: "cpe:2.3:h:hp:" + n + ":-:*:*:*:*:*:*:*"})
		}
		return c
	}
	m528 := []string{"1ps54a", "1ps55a", "1pv49a", "1pv64a", "1pv65a", "1pv66a", "1pv67a"}
	all["newer line"] = []match.Configuration{on("4", "2409000_000001", "b5l46a"), on("5", "2505000_000001", m528...)}
	all["this line"] = []match.Configuration{on("4", "2410028_055004", m528...)}
	for _, tt := range []struct{ model, firmware, cves, want string }{
		// For one of them, HP only names the repair in the next line for this model, and nothing in this one ends that.
		{"LaserJet MFP M528", "2410028_055003", "newer line, this line", "2410028_055004"},
		{"LaserJet MFP M528", "2503213_000000", "", "2508402_000075"},
		{"LaserJet M507", "2503213_000000", "", "2508402_000087"},
		{"Color LaserJet FlowMFP M577", "2508402_000115", "", "2508402_000116"},
		{"LaserJet M507", "2507252_000001", "CVE-2024-0407", "2507252_046139"},
		// HP names a release, and a printer says a revision.
		{"LaserJet M507", "2502507_000001", "CVE-2021-3821", "2503213"},
		{"LaserJet M507", "2502507_000001", "CVE-2021-3821 CVE-2023-5113", "2507050"},
		{"LaserJet MFP M528", "2410028_055003", "", "2411177"}, // 4.11.2.1
	} {
		it, ok := match.Runs(match.Machine{Maker: "HP", Model: tt.model, Firmware: tt.firmware, ModelIsSure: true})
		if !ok || len(it.Models) == 0 {
			t.Fatalf("%s runs %+v", tt.model, it)
		}
		var records []match.Record
		for id, configurations := range all {
			if tt.cves == "" || strings.Contains(tt.cves, id) {
				records = append(records, match.Record{CVE: id, NVD: configurations})
			}
		}
		if r := match.RepairOf(it.Service(), records); r.Version != tt.want || r.Later {
			t.Errorf("%s with %s and %q: %+v, want %s", tt.model, tt.firmware, tt.cves, r, tt.want)
		}
	}
}

// A limit is a release or a revision, and one that isn't in HP's list only leaves the revisions open that came between its neighbors.
func TestReleasesOfFutureSmart(t *testing.T) {
	t.Parallel()
	before := func(v string) match.Criterion { return match.Criterion{EndExcluding: v} }
	for _, tt := range []struct {
		revision string
		limits   match.Criterion
		want     string
	}{
		{"2510156_000001", before("5.11"), "likely"}, // 5.10.0.7 is the newest that's known
		{"2511300_000001", before("5.11"), "possible other_numbers"},
		{"2508048_000001", before("5.8.1"), "likely"}, // 5.8
		{"2508200_000001", before("5.8.1"), "possible other_numbers"},
		{"2508385_000001", before("5.8.1"), ""}, // 5.8.1.1
		{"2501124_000001", before("5.0"), ""},
		{"2501200_000001", before("5.1"), ""}, // it's one of the two that are 5.1
		{"2509076_000001", match.Criterion{EndIncluding: "5.9"}, "likely"},
		{"2509078_000001", match.Criterion{EndIncluding: "5.9"}, "likely"},
		{"2509087_000001", match.Criterion{EndIncluding: "5.9"}, ""},
		{"2505701_000001", match.Criterion{StartIncluding: "5.6", EndExcluding: "5.6.0.2"}, ""},
		{"2506116_000001", match.Criterion{StartIncluding: "5.6", EndExcluding: "5.6.0.2"}, "likely"},
		{"2506649_000001", match.Criterion{StartIncluding: "5.6", EndExcluding: "5.6.0.2"}, ""},
		{"2506116_000001", match.Criterion{StartExcluding: "5.6", EndExcluding: "5.7"}, ""},
		{"2506421_000001", match.Criterion{StartExcluding: "5.6", EndExcluding: "5.7"}, "likely"},
		{"2507050_000099", match.Criterion{StartIncluding: "5.6", EndExcluding: "2507050_000100"}, "likely"},
		{"2507050_000100", match.Criterion{StartIncluding: "5.6", EndExcluding: "2507050_000100"}, ""},
	} {
		tt.limits.Vulnerable, tt.limits.Criteria = true, "cpe:2.3:o:hp:futuresmart_5:*:*:*:*:*:*:*:*"
		m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:o:hp:futuresmart_5:" + tt.revision + ":*:*:*:*:*:*:*"}}).
			Evaluate([]match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: []match.Criterion{tt.limits}}}}})
		got := string(m.Confidence)
		for _, c := range m.Caveats {
			got += " " + string(c)
		}
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("%s, and the limits are %+v: %q, want %q", tt.revision, tt.limits, got, tt.want)
		}
	}
}

// What a CVE needs a machine for depends on which one it is.
func TestHardware(t *testing.T) {
	t.Parallel()
	const on = "cpe:2.3:h:"
	for _, tt := range []struct{ models, needs, want string }{
		{"example:x100", "example:x100:-", "likely"},
		{"example:x_100-lv", "example:x-100_lv:-", "likely"}, // the same, written in another way
		{"example:x100", "example:x200:-", ""},
		{"example:x100", "other:x100:-", ""},
		{"example:x100-lv", "example:x100:-", "possible system"}, // one of them, or not
		{"example:x100", "example:x100-lv:-", "possible system"},
		{"example:x100", "example:x1000:-", ""},
		{"example:x100", "example:x100:rev_b", "possible system"},
		{"hp:x100", "hpe:x100:-", "likely"},
		{"", "example:x100:-", "possible system"},
		{"example:x100 example:x200", "example:x100:-", "possible model"},
		{"example:x100 example:x200", "example:x100:- example:x200:-", "likely"},
		{"example:x100 example:x200", "example:x300:-", ""},
	} {
		s := match.Service{CPEs: []string{"cpe:2.3:o:example:firmware:1.4:*:*:*:*:*:*:*"}}
		for _, m := range strings.Fields(tt.models) {
			s.Models = append(s.Models, on+m+":-:*:*:*:*:*:*:*")
		}
		c := match.Configuration{Operator: "AND", Nodes: []match.Node{
			{Operator: "OR", Criteria: []match.Criterion{{Vulnerable: true, Criteria: "cpe:2.3:o:example:firmware:*:*:*:*:*:*:*:*", EndExcluding: "2.0"}}}, {Operator: "OR"},
		}}
		for _, n := range strings.Fields(tt.needs) {
			c.Nodes[1].Criteria = append(c.Nodes[1].Criteria, match.Criterion{Criteria: on + n + ":*:*:*:*:*:*:*"})
		}
		m, ok := match.New(s).Evaluate([]match.Configuration{c})
		got := string(m.Confidence)
		for _, c := range m.Caveats {
			got += " " + string(c)
		}
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("%q, for a CVE on %q: %q, want %q", tt.models, tt.needs, got, tt.want)
		}
	}
}
