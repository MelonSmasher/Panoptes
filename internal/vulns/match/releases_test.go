package match_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Firewalls and switches with the versions that they say, against real records of their makers, and against what the NVD writes about the
// same systems. It's never more than possible, because nobody knows whether what a CVE needs is switched on.
func TestSystemsRepairedByRelease(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "vendor", "testdata", "releases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records map[string][]vendor.Statement
	if err := json.Unmarshal(raw, &records); err != nil {
		t.Fatal(err)
	}
	by := func(cve string) []match.Configuration { return vendor.Read(records[cve]) }
	nvd := func(criteria ...match.Criterion) []match.Configuration {
		for i := range criteria {
			criteria[i].Vulnerable = true
		}
		return []match.Configuration{{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}}}
	}
	const pan, junos, evolved, eos = "cpe:2.3:o:paloaltonetworks:pan-os:", "cpe:2.3:o:juniper:junos:", "cpe:2.3:o:juniper:junos_os_evolved:", "cpe:2.3:o:arista:eos:"
	const rest = ":*:*:*:*:*:*"
	oneByOne := nvd(match.Criterion{Criteria: pan + "10.2.8:h10" + rest}, match.Criterion{Criteria: pan + "10.2.8:-" + rest}, match.Criterion{Criteria: pan + "*:*" + rest, StartIncluding: "10.1.0", EndExcluding: "10.1.14"})
	ofJunos := nvd(match.Criterion{Criteria: junos + "*:*" + rest, EndExcluding: "21.2"}, match.Criterion{Criteria: junos + "21.2:r1" + rest}, match.Criterion{Criteria: junos + "21.2:r1-s1" + rest},
		match.Criterion{Criteria: junos + "21.4:*" + rest}, match.Criterion{Criteria: junos + "15.1x49:d10" + rest})
	branch := nvd(match.Criterion{Criteria: junos + "*:*" + rest, EndIncluding: "20.3"})
	release := nvd(match.Criterion{Criteria: junos + "*:*" + rest, StartIncluding: "22.4", EndIncluding: "22.4r3-s1"})
	before := vendor.Read([]vendor.Statement{{Vendor: "Juniper Networks", Product: "Junos OS", DefaultStatus: "unaffected", Versions: []vendor.Version{{Version: "22.4", LessThan: "22.4R3-S1", Status: "affected"}}}})
	ofEOS := nvd(match.Criterion{Criteria: eos + "*:*" + rest, StartIncluding: "4.23", EndIncluding: "4.23.9"}, match.Criterion{Criteria: eos + "*:*" + rest, StartIncluding: "4.26.0", EndExcluding: "4.26.10m"},
		match.Criterion{Criteria: eos + "4.21.0f:*" + rest})
	firewall := func(version string) match.Machine {
		return match.Machine{System: "pan-os", Maker: "Palo Alto Networks", Firmware: version}
	}
	juniper := func(version string) match.Machine { return match.Machine{System: "junos", Version: version} }
	arista := func(version string) match.Machine { return match.Machine{System: "eos", Version: version} }
	for _, tt := range []struct {
		m           match.Machine
		product     string
		nvd, vendor []match.Configuration
		want        bool
	}{
		{firewall("11.1.2-h15"), "PAN-OS", nil, by("CVE-2024-3393"), true},
		{firewall("11.1.2-h16"), "PAN-OS", nil, by("CVE-2024-3393"), false},
		{firewall("11.1.3-h1"), "PAN-OS", nil, by("CVE-2024-3393"), true},
		{firewall("11.1.5"), "PAN-OS", nil, by("CVE-2024-3393"), false},
		{firewall("10.2.8-h10"), "PAN-OS", oneByOne, nil, true},
		{firewall("10.2.8-h11"), "PAN-OS", oneByOne, nil, false},
		{firewall("10.2.8"), "PAN-OS", oneByOne, nil, true},
		{firewall("10.1.13-h2"), "PAN-OS", oneByOne, nil, true},
		{firewall("10.1.14"), "PAN-OS", oneByOne, nil, false},
		// The NVD doesn't know this one, and the maker does.
		{firewall("11.1.4-h6"), "PAN-OS", oneByOne, by("CVE-2024-3393"), true},

		{juniper("23.2R1.14"), "Junos OS", nil, by("CVE-2024-30395"), true},
		{juniper("23.2R1-S2.3"), "Junos OS", nil, by("CVE-2024-30395"), false},
		{juniper("23.2R2-S7.6"), "Junos OS", nil, by("CVE-2026-101995"), true},
		{juniper("23.2R2-S7.7"), "Junos OS", nil, by("CVE-2026-101995"), false},
		{juniper("20.4R3-S9.2"), "Junos OS", ofJunos, nil, true},
		{juniper("21.2R1.7"), "Junos OS", ofJunos, nil, true},
		{juniper("21.2R1-S1.4"), "Junos OS", ofJunos, nil, true},
		{juniper("21.2R1-S2.1"), "Junos OS", ofJunos, nil, false},
		{juniper("21.2R3.8"), "Junos OS", ofJunos, nil, false},
		{juniper("21.4R3-S5.4"), "Junos OS", ofJunos, nil, true},
		{juniper("15.1X49-D10.4"), "Junos OS", ofJunos, nil, true},
		{juniper("15.1X49-D20.6"), "Junos OS", ofJunos, nil, true}, // it's older than 21.2
		// "Up to 20.3" is about each release of 20.3.
		{juniper("20.3R3-S2.1"), "Junos OS", branch, nil, true},
		{juniper("20.4R1.12"), "Junos OS", branch, nil, false},
		{juniper("22.4R3"), "Junos OS", nil, before, true},
		{juniper("22.4R3.25"), "Junos OS", nil, before, true},
		{juniper("22.4R3-S1.5"), "Junos OS", nil, before, false},
		// The last number is only the build.
		{juniper("22.4R3-S1.5"), "Junos OS", release, nil, true},
		{juniper("22.4R3-S2.1"), "Junos OS", release, nil, false},
		{juniper("22.4R3-S10.1"), "Junos OS", release, nil, false},
		// Evolved is a system of its own, whatever a record says about the other one.
		{juniper("21.4R3-S5.4-EVO"), "Junos OS Evolved", ofJunos, nil, false},
		{juniper("23.2R1-S1.5-EVO"), "Junos OS Evolved", nil, by("CVE-2024-30395"), true},
		{juniper("23.2R1-S2.3-EVO"), "Junos OS Evolved", nil, by("CVE-2024-30395"), false},

		{arista("4.33.1F"), "Arista EOS", nil, by("CVE-2025-1260"), true},
		{arista("4.33.2F"), "Arista EOS", nil, by("CVE-2025-1260"), false},
		{arista("4.23.9M"), "Arista EOS", ofEOS, nil, true},
		{arista("4.23.10M"), "Arista EOS", ofEOS, nil, false},
		{arista("4.26.9M"), "Arista EOS", ofEOS, nil, true},
		{arista("4.26.10M"), "Arista EOS", ofEOS, nil, false},
		{arista("4.21.0F"), "Arista EOS", ofEOS, nil, true},
		{arista("4.21.1F"), "Arista EOS", ofEOS, nil, false},
	} {
		it, ok := match.Runs(tt.m)
		if !ok || it.Product != tt.product || it.Version != tt.m.Version+tt.m.Firmware {
			t.Errorf("%+v runs %+v, %t", tt.m, it, ok)
			continue
		}
		m, ok := match.New(it.Service()).Consider("CVE-2099-0001", tt.nvd, tt.vendor)
		if ok != tt.want || ok && (m.Confidence != match.Possible || !slices.Contains(m.Caveats, match.Conditional)) {
			t.Errorf("%s %s: %t %s %v, want %t, and no more than possible", it.Product, it.Version, ok, m.Confidence, m.Caveats, tt.want)
		}
	}
	for _, m := range []match.Machine{firewall(""), firewall("PA-000"), firewall("11.1"), juniper(""), juniper("23.2"), juniper("23.2R1-S2.3 something"), arista("4.33"), arista("4.33.1F-DPE"),
		{System: "linux", Firmware: "11.1.2-h16"}, {System: "ios", Version: "15.2"}} {
		if it, ok := match.Runs(m); ok {
			t.Errorf("%+v is compared as %+v", m, it)
		}
	}
}
