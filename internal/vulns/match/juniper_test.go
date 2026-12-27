package match_test

import (
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// CVE-2023-36844 is about the EX Series, and CVE-2023-36846 about the SRX Series. Attackers use both, so it matters which device hears of
// which. The records are as they were on 25 December 2026, with a few of the NVD's versions and models.
func TestJunosBySeries(t *testing.T) {
	t.Parallel()
	var records map[string]struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	read(t, "juniper.json", &records)
	const ex, srx = "CVE-2023-36844", "CVE-2023-36846"
	const yes, no, unsure = "possible conditional", "", "possible conditional system"
	sure := func(models ...string) match.Machine {
		m := match.Machine{System: "junos", Version: "22.4R2.8", ModelIsSure: true}
		if m.Units = models; len(models) == 1 {
			m.Model, m.Units = models[0], nil
		}
		return m
	}
	maybe := func(models ...string) match.Machine {
		m := sure(models...)
		m.ModelIsSure = false
		return m
	}
	for _, tt := range []struct {
		what string
		m    match.Machine
		// by the NVD and Juniper together, by Juniper alone, and by the NVD alone
		ex, srx [3]string
	}{
		{"a switch", sure("EX3400-48P"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		{"a firewall", sure("SRX345"), [3]string{no, no, no}, [3]string{yes, yes, yes}},
		{"a router", sure("MX204"), [3]string{no, no, no}, [3]string{no, no, no}},
		{"a newer model than the NVD's", sure("EX4100-48P"), [3]string{yes, yes, unsure}, [3]string{no, no, no}},
		{"a stack of two models", sure("EX3400-48P", "EX4300-48T"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		// It has what any of its models has, whichever comes first.
		{"the NVD's list has the second one", sure("EX4100-48P", "EX4300-48T"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		{"the NVD's list has the first one", sure("EX2300-24T", "EX4100-48P"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		{"a stack of two series", sure("EX4300-48T", "QFX5100-48S"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		{"the same one the other way round", sure("QFX5100-48S", "EX4300-48T"), [3]string{yes, yes, yes}, [3]string{no, no, no}},
		{"a stack with something odd in it", sure("EX3400-48P", "Example"), [3]string{yes, yes, yes}, [3]string{unsure, unsure, unsure}},
		{"something odd, and then two others", sure("Example", "QFX5100-48S", "EX4300-48T"), [3]string{yes, yes, yes}, [3]string{unsure, unsure, unsure}},
		{"a stack of nothing that's known", sure("Example", "Other"), [3]string{unsure, unsure, unsure}, [3]string{unsure, unsure, unsure}},
		{"a stack that's only probable", maybe("QFX5100-48S", "EX4300-48T"), [3]string{yes, yes, yes}, [3]string{unsure, unsure, unsure}},
		{"a model that's only probable", maybe("EX3400-48P"), [3]string{yes, yes, yes}, [3]string{unsure, unsure, unsure}},
		{"no model", match.Machine{System: "junos", Version: "22.4R2.8"}, [3]string{unsure, unsure, unsure}, [3]string{unsure, unsure, unsure}},
		{"a virtual firewall", sure("vSRX"), [3]string{no, no, no}, [3]string{unsure, unsure, unsure}},
	} {
		it, ok := match.Runs(tt.m)
		if !ok {
			t.Fatalf("%s runs nothing", tt.what)
		}
		s := match.New(it.Service())
		for cve, want := range map[string][3]string{ex: tt.ex, srx: tt.srx} {
			r := records[cve]
			nvd, by := r.Configurations, vendor.Read(r.Affected)
			for i, both := range [3][2][]match.Configuration{{nvd, by}, {nil, by}, {nvd, nil}} {
				got := ""
				if m, ok := s.Weigh(both[0], both[1]); ok {
					got = string(m.Confidence)
					seen := map[match.Caveat]bool{}
					for _, c := range m.Caveats {
						if !seen[c] {
							got += " " + string(c)
						}
						seen[c] = true
					}
				}
				if got != want[i] {
					t.Errorf("%s has %s, case %d: %q, want %q", tt.what, cve, i, got, want[i])
				}
			}
		}
	}

	// People read which machines it's about.
	by := vendor.Read(records[srx].Affected)
	names, software := match.Needs(by[0].Nodes[0].Criteria[0], by)
	if got := strings.Join(names, ", "); got != "SRX Series" || software {
		t.Errorf("it's about %q, %t", got, software)
	}
	names, _ = match.Needs(records[ex].Configurations[0].Nodes[0].Criteria[0], records[ex].Configurations)
	if got := strings.Join(names, ", "); got != "EX2300, EX3400, EX4300, EX9200" {
		t.Errorf("by the NVD, it's about %q", got)
	}
}

// If a platform can't be read, or none is named, it can be about every device, as before.
func TestJunosWithoutASeries(t *testing.T) {
	t.Parallel()
	it, _ := match.Runs(match.Machine{System: "junos", Version: "22.4R2.8", Model: "EX3400-48P", ModelIsSure: true})
	for _, tt := range []struct {
		platforms []string
		want      bool
	}{
		{nil, true}, {[]string{"QFabric System"}, true}, {[]string{"SRX Series", "QFabric System"}, true}, {[]string{"all products and platforms"}, true},
		{[]string{"SRX Series", "MX Series"}, false}, {[]string{"SRX Series", "EX and QFX Series"}, true}, {[]string{"SRX Series, EX3400"}, true},
		{[]string{"SRX-EX Series"}, true}, {[]string{"SRX-MX Series"}, false}, {[]string{"SRX345-EX3400"}, true}, {[]string{"SRX-except"}, true}, {[]string{"SRX5000-Series"}, false},
	} {
		by := vendor.Read([]vendor.Statement{{Vendor: "Juniper Networks", Product: "Junos OS", Platforms: tt.platforms, DefaultStatus: "unaffected",
			Versions: []vendor.Version{{Version: "22.4", LessThan: "22.4R3", Status: "affected"}}}})
		m, ok := match.New(it.Service()).Weigh(nil, by)
		if ok != tt.want || ok && (m.Confidence != match.Possible || strings.Contains(string(m.Platform), "un")) {
			t.Errorf("%q: %t, %+v, want %t", tt.platforms, ok, m, tt.want)
		}
	}
}
