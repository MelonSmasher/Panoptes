package vendor

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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
		"one repair for all":            {`{"version":"11.2.0","lessThan":"11.2.3","status":"affected"}`, "[11.2.0..11.2.3)"},
		"one release left out":          {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.4-h2","status":"affected"}`, "[11.1.0..11.1.2-h1) [11.1.3..11.1.4-h2)"},
		"the next release has it":       {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.3, 11.1.4-h2","status":"affected"}`, "[11.1.0..11.1.2-h1)"},
		"the end once more":             {`{"version":"11.1.0","lessThan":"11.1.4-h2","changes":[{"at":"11.1.4-h2","status":"unaffected"}],"status":"affected"}`, "[11.1.0..11.1.4-h2)"},
		"starts after the first repair": {`{"version":"11.1.4","lessThan":"11.1.2-h1, 11.1.4-h2","status":"affected"}`, "[11.1.4..11.1.4-h2)"},
		"two branches":                  {`{"version":"11.0.0","lessThan":"11.0.2-h1, 11.1.3","status":"affected"}`, ""},
		"one that can't be read":        {`{"version":"11.1.0","lessThan":"11.1.2-h1, 11.1.x","status":"affected"}`, ""},
		"it comes back":                 {`{"version":"11.1.0","lessThan":"11.1.4","changes":[{"at":"11.1.2","status":"unaffected"},{"at":"11.1.3","status":"affected"}],"status":"affected"}`, ""},
		"a branch without a repair":     {`{"version":"11.0","lessThan":"11.0*","status":"affected"}`, "[11.0..11.1)"},
		"another branch as the end":     {`{"version":"11.0","lessThan":"11.1*","status":"affected"}`, ""},
		"up to and including":           {`{"version":"11.1.0","lessThanOrEqual":"11.1.4-h2","status":"affected"}`, ""},
		"another range can be read":     {`{"version":"11.1.0","lessThan":"soon","status":"affected"},{"version":"11.2.0","lessThan":"11.2.3","status":"affected"}`, "[11.2.0..11.2.3)"},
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
