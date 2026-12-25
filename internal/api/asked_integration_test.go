//go:build integration

package api

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

// A result says how sure it is about the vulnerability that somebody has searched for, and not only about
// the worst one that the device has.
func TestIntegrationAskedVulnerabilities(t *testing.T) {
	t.Parallel()
	f, _ := vulnerable(t)
	ask := func(org, text string, devices ...string) map[string][]*apiv1.AskedVulnerability {
		t.Helper()
		var hits []*apiv1.Hit
		for _, id := range devices {
			hits = append(hits, &apiv1.Hit{DeviceId: id})
		}
		q := query.Parse(text, query.Options{Phase: indexer.Phase})
		if err := f.srv.askedHits(context.WithoutCancel(t.Context()), org, q, hits); err != nil {
			t.Fatal(err)
		}
		out := map[string][]*apiv1.AskedVulnerability{}
		for _, h := range hits {
			if v := h.GetAskedVulnerabilities(); v != nil {
				out[h.GetDeviceId()] = v
			}
		}
		return out
	}
	check := func(what string, got, want map[string][]*apiv1.AskedVulnerability) {
		t.Helper()
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	place := func(port uint32, product string, likely, suppressed bool) *apiv1.AskedVulnerability_Place {
		return &apiv1.AskedVulnerability_Place{Port: port, Transport: "tcp", Product: product, Version: "1.4", Likely: likely, Suppressed: suppressed}
	}
	possible := &apiv1.AskedVulnerability{CveId: "CVE-2024-0003", Severity: "high", Possible: 1, Places: []*apiv1.AskedVulnerability_Place{place(22, "SSH", false, false)}}
	worse := &apiv1.AskedVulnerability{CveId: "CVE-2024-0002", Severity: "medium", Exploited: true, Likely: 1, Places: []*apiv1.AskedVulnerability_Place{place(443, "Web", true, false)}}

	check("one that's only possible", ask("acme", "vuln:CVE-2024-0003", "d1", "d2"), map[string][]*apiv1.AskedVulnerability{"d2": {possible}})
	check("two of them, in the order of the query", ask("acme", "vuln:CVE-2024-0002,CVE-2024-0001", "d2", "d1"), map[string][]*apiv1.AskedVulnerability{"d1": {
		worse,
		{CveId: "CVE-2024-0001", Severity: "critical", Likely: 2, Places: []*apiv1.AskedVulnerability_Place{place(80, "Web", true, false), place(443, "Web", true, false)}},
	}})
	check("no CVE", ask("acme", "vuln.kev:true", "d1", "d2"), map[string][]*apiv1.AskedVulnerability{})
	check("another organization's devices", ask("other", "vuln:CVE-2024-0001", "d1", "d2"), map[string][]*apiv1.AskedVulnerability{})

	f.exec(`INSERT INTO vuln_suppressions (org_id, suppression_id, device_id, cve_id, port, reason, note, created_by, created_at) VALUES ('acme', 's', 'd1', 'CVE-2024-0001', 80, 'accepted', '', 'acme-member', $1)`, noon)
	f.exec(`UPDATE vuln_matches SET confidence = 'possible', caveats = '{packaged}' WHERE port = 443 AND cve_id = 'CVE-2024-0001'`)
	check("suppressed on one of the ports, and only possible on the other", ask("acme", "vuln:CVE-2024-0001", "d1"), map[string][]*apiv1.AskedVulnerability{"d1": {
		{CveId: "CVE-2024-0001", Severity: "critical", Possible: 1, Suppressed: 1, Places: []*apiv1.AskedVulnerability_Place{place(443, "Web", false, false), place(80, "Web", true, true)}},
	}})
}
