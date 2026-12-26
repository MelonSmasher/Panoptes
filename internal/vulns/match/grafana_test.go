package match_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// The five CVEs of which the NVD has it the wrong way round, as it had them on 25 December 2026. Grafana's advisories say "Fixed Versions:
// >=11.6.14 <12.0.0" and so on, and the NVD has those as the affected ones. So it's right that these lines contradict the NVD: whoever turns
// them round tells people with the repair to update, and the others that they're fine.
func TestSwapped(t *testing.T) {
	t.Parallel()
	type record struct {
		Configurations []match.Configuration `json:"configurations"`
		Affected       []vendor.Statement    `json:"affected"`
	}
	var records map[string]record
	read(t, "grafana.json", &records)
	if ids := slices.Sorted(maps.Keys(records)); !slices.Equal(ids, match.Swapped()) {
		t.Fatalf("the records are about %v, and the lines with the mark about %v", ids, match.Swapped())
	}
	const flag = "CVE-2026-27876" // only with a feature that not everybody has turned on
	first := map[string]string{flag: "11.6.0", "CVE-2026-27877": "9.3.0", "CVE-2026-27879": "8.0.0", "CVE-2026-27880": "12.1.0", "CVE-2026-28375": "8.1.0"}
	older := map[string]string{flag: "11.5.9", "CVE-2026-27877": "9.2.9", "CVE-2026-27879": "7.5.17", "CVE-2026-27880": "12.0.9", "CVE-2026-28375": "8.0.7"}
	for id, r := range records {
		wrong, by := r.Configurations, vendor.Read(r.Affected)
		// The same as the vendor says, as if the NVD had put it right.
		right := vendor.Read(r.Affected)
		for i := range right {
			right[i].Closed = false
			for j := range right[i].Nodes[0].Criteria {
				right[i].Nodes[0].Criteria[j].Caveat = ""
			}
		}
		if match.PutRight(id, wrong) || match.PutRight(id, nil) || !match.PutRight(id, right) {
			t.Errorf("%s: it's put right: as it is %t, with nothing %t, and with the vendor's versions %t", id, match.PutRight(id, wrong), match.PutRight(id, nil), match.PutRight(id, right))
		}
		affected := map[string]bool{older[id]: false, first[id]: true, "12.1.9": true, "12.1.10": false, "12.2.7": true, "12.2.8": false, "12.3.5": true, "12.3.6": false, "12.4.1": true, "12.4.2": false, "13.0.0": false}
		if id != "CVE-2026-27880" {
			affected["11.6.13"], affected["11.6.14"], affected[`11.6.14\+security-04`] = true, false, false
		}
		for version, want := range affected {
			name := "cpe:2.3:a:grafana:grafana:" + version + ":*:*:*:*:*:*:*"
			s := match.New(match.Service{CPEs: []string{name}})
			for what, nvd := range map[string][]match.Configuration{"with the NVD as it is": wrong, "without the NVD": nil, "once it's put right": right} {
				m, ok := s.Consider(id, nvd, by)
				if ok != want {
					t.Errorf("%s in %s, %s: %t, want %t", id, version, what, ok, want)
					continue
				}
				if !ok {
					continue
				}
				sure := match.Likely
				if id == flag && what != "once it's put right" {
					sure = match.Possible
				}
				if m.Confidence != sure {
					t.Errorf("%s in %s, %s: %s %v, want %s", id, version, what, m.Confidence, m.Caveats, sure)
				}
				n, noticed := match.NoticeFor(id, m.CPE, nvd)
				if link := "https://grafana.com/security/security-advisories/" + strings.ToLower(id) + "/"; noticed != (what != "once it's put right") || noticed && n.Link != link {
					t.Errorf("%s in %s, %s: the notice is %+v, %t", id, version, what, n, noticed)
				}
			}
		}
		// The version to update to is the first one with the repair, and not the first one that the NVD calls fine.
		repair := match.RepairOf(match.Service{CPEs: []string{"cpe:2.3:a:grafana:grafana:12.2.1:*:*:*:*:*:*:*"}}, []match.Record{{CVE: id, NVD: wrong, Vendor: by}})
		if repair.Version != "12.2.8" || repair.Later {
			t.Errorf("%s in 12.2.1 is repaired by %+v, want 12.2.8", id, repair)
		}
	}
}
