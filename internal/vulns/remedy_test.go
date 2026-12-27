package vulns

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Device-specific details must survive the shared version lookup.
func TestRepairRequests(t *testing.T) {
	t.Parallel()
	const name = "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"
	cves := []string{"first", "second"}
	one := &match.Itself{CPE: name, Models: []string{"one"}}
	two := &match.Itself{CPE: name, Models: []string{"two"}}
	ordinary := match.Service{CPEs: []string{name}}
	mac, linux := ordinary, ordinary
	mac.On, linux.OS = "macOS", "Linux"
	list := []Affected{
		{CPE: name, CVEs: cves},
		{CPE: name, CVEs: cves, Endless: cves[:1]},
		{CPE: name, CVEs: cves, Maker: "Apple"},
		{CPE: name, CVEs: cves, OS: "Linux"},
		{CPE: name, CVEs: cves, Firmware: classify.MaybeWithFirmware},
		{CPE: name, CVEs: cves, Firmware: classify.WithFirmware},
		{CPE: name, CVEs: cves, Endless: cves},
		{CPE: name, CVEs: cves, Says: "distribution"},
		{CPE: name, CVEs: cves, OwnSystem: true, Itself: one},
		{CPE: name, CVEs: cves, OwnSystem: true, Itself: two},
		{CPE: name, CVEs: cves},
	}
	software, requests := repairRequests(list)
	if len(software) != 5 || len(requests) != len(list) {
		t.Fatalf("%d lookups and %d requests, want 5 and %d", len(software), len(requests), len(list))
	}
	common := keyOf(ordinary)
	for i, want := range []string{common, common, keyOf(mac), keyOf(linux), common, "", "", "", keyOf(one.Service()), keyOf(two.Service()), common} {
		if requests[i].key != want || requests[i].firmware != list[i].Firmware {
			t.Errorf("request %d has key %q and firmware %v, want %q and %v", i, requests[i].key, requests[i].firmware, want, list[i].Firmware)
		}
	}
}
