//go:build integration

package results

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Which network a device is in goes by its first address, and a smaller range in a network is one of its own.
func TestIntegrationWhoIsInAClosedNetwork(t *testing.T) {
	t.Parallel()
	e := newEvening(t, 4)
	e.closed["cellar"] = true
	e.has("cellar", 250, 0)
	e.goes(e.now.Add(5*time.Minute), "")
	e.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'e1', 'old', 'Eye', 'lan')`)
	e.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r1', 'old', 'lan', 'e1', 'attached', '198.18.64.128/28', 'eth0')`)
	shut := func(device string) bool {
		t.Helper()
		var is bool
		if err := pgx.BeginFunc(t.Context(), e.pool, func(tx pgx.Tx) error {
			crew, err := loadCrew(t.Context(), tx, "acme", e.now)
			if err != nil {
				return err
			}
			c := crew.circles()[0]
			closed, err := e.r.closedNetworks(t.Context(), tx, "acme", c, e.now)
			if err != nil {
				return err
			}
			w, err := e.r.dueBySite(t.Context(), tx, "acme", c.lanes, nil, 1000, false, closed, nil, e.now)
			if err != nil {
				return err
			}
			for _, d := range w.lists[1] {
				if d.device == device {
					is = d.shut
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return is
	}
	e.exec(`UPDATE enrichment_schedule SET due_at = $1 WHERE device_id IN ('cellar00130', 'cellar00200', 'cellar00201')`, e.now)
	e.bind("cellar00201", "lan", "203.0.113.7")
	if shut("cellar00130") || !shut("cellar00200") || !shut("cellar00201") {
		t.Errorf("whether they're in the closed network: %v, %v and %v, want false, true and true", shut("cellar00130"), shut("cellar00200"), shut("cellar00201"))
	}
}
