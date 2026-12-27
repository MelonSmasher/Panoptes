package match_test

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// The NVD lists the models that CVE-2026-7473 is about, and attackers use it. A switch that's on the list is one of them, however its number is
// written. Any other one can be, so nothing is ruled out. The record is as it was on 25 December 2026, with a few of the models.
func TestAristaByModel(t *testing.T) {
	t.Parallel()
	var records map[string]struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	read(t, "arista.json", &records)
	r := records["CVE-2026-7473"]
	const (
		told     = "possible conditional"
		vague    = "possible every_version conditional" // it's one of them, but Arista only says "up to 4.30", and older branches can be repaired
		unlisted = "possible every_version conditional system"
	)
	for _, tt := range []struct{ model, version, want string }{
		{"DCS-7280SR3-48YC8", "4.33.1F", told}, {"DCS-7280SR3-48YC8-F", "4.33.1F", told}, {"DCS-7280SR3-48YC8-R", "4.35.2F", told}, {"7280SR3-48YC8", "4.31.5M", told},
		{"DCS-7020TR-48-F", "4.32.3M", told}, {"DCS-7280SR2-48YC6-M-F", "4.33.1F", told}, {"DCS-7280SR3-48YC8-F", "4.36.0F", told},
		{"DCS-7280SR3-48YC8-F", "4.30.5M", vague}, {"DCS-7020TR-48-F", "4.28.3M", vague},
		{"", "4.33.1F", unlisted}, {"DCS-7280SR3K-48YC8-F", "4.33.1F", unlisted}, {"DCS-7280SR3-48YC8-M", "4.33.1F", unlisted}, {"DCS-7280SR3-48YC", "4.33.1F", unlisted},
		{"DCS-7508N", "4.33.1F", unlisted}, {"DCS-7050TX-64-F", "4.33.1F", unlisted}, {"Example", "4.33.1F", unlisted},
	} {
		it, ok := match.Runs(match.Machine{System: "eos", Version: tt.version, Model: tt.model, ModelIsSure: true})
		if !ok {
			t.Fatalf("%q runs nothing", tt.model)
		}
		m, ok := match.New(it.Service()).Weigh(r.Configurations, vendor.Read(r.Affected))
		got, seen := string(m.Confidence), map[match.Caveat]bool{}
		for _, c := range m.Caveats {
			if !seen[c] {
				got += " " + string(c)
			}
			seen[c] = true
		}
		if !ok || got != tt.want {
			t.Errorf("%q with %s: %t, %q, want %q", tt.model, tt.version, ok, got, tt.want)
		}
	}
}
