//go:build integration

package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Somebody brings a switch back into service while a reading of another one is being worked in. The one that's back isn't
// among those that were loaded for that. Its ports aren't taken for another switch's, and the reading isn't held up.
func TestIntegrationASwitchComesBackInTheMiddle(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	const ports = `SELECT infrastructure_device_id AS a, name AS b, role AS c, coalesce(leads_to, '') AS d FROM infrastructure_interfaces ORDER BY 1, 2`
	before := w.query(t, ports)
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = now() WHERE infrastructure_device_id = 'core-1'`)
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		network, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		if _, err := w.seen.Exec(ctx, `UPDATE infrastructure_devices SET poller_eye_id = 'east' WHERE infrastructure_device_id = 'core-1'`); err != nil {
			return err
		}
		return newSwitches(tx, "acme", network, i.engineFor(network), newEvidence("acme", time.Now(), network, &i.cfg, nil)).rewire(ctx)
	}); err != nil {
		t.Fatalf("the wiring can't be worked out: %v", err)
	}
	w.one(t, i, n.read(t, w, w.at(5), "access-1")...)
	w.want(t, "the ports, after the next reading", ports, before...)
}
