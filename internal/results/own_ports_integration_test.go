//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Somebody has said that some ports really are the device's. After a split, that's still so for each port where it is now. After
// an undone merge, what was said before it is still there, and only what came since is copied.
func TestIntegrationOwnPortsAfterASplit(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		rec  *inventory.Record
		want []string
	}{
		"split off":      {nil, []string{"nas tcp 53", "nas tcp 80", "nas tcp 9100", "nas udp 53", "part tcp 53", "part udp 53"}},
		"a merge undone": {&inventory.Record{}, []string{"nas tcp 53", "nas tcp 80", "nas tcp 9100", "nas udp 53", "part tcp 53"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			w.device("nas")
			w.device("part")
			w.bind("nas", "lan", "192.0.2.10")
			w.bind("nas", "lan", "192.0.2.11")
			for ip, port := range map[string]int{"192.0.2.10": 9100, "192.0.2.11": 53} {
				w.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, device_id, generation, protocol, product, version, data, service, worker_id, first_seen, since, last_seen)
					SELECT 'acme', 'lan', $1::text::inet, 'tcp', $2, 'nas', b.generation, '', '', '', '', '', 'w1', $3, $3, $3 FROM bindings b WHERE b.ip = $1::text::inet`, ip, port, w.now)
			}
			// 80 was at the address that stays, and nobody knows where UDP 53 was.
			w.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason, own_looks)
				VALUES ('acme', 'lan', '192.0.2.10', 'tcp', 80, 'nas', '', '', '', '', '', 'w1', $1, $1, $1, 'closed', 0)`, w.now)
			merged := w.now.Add(-time.Hour)
			for port, at := range map[int]time.Time{9100: w.now, 53: w.now, 80: w.now} {
				w.exec(`INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', 'nas', 'tcp', $1, 'u1', $2)`, port, at)
			}
			w.exec(`INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ('acme', 'nas', 'udp', 53, 'u1', $1)`, merged.AddDate(0, 0, -60))
			w.exec(`UPDATE bindings SET device_id = 'part' WHERE ip = '192.0.2.11'`)
			if err := w.r.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				if c.rec != nil {
					tx.Undoing(c.rec, merged, w.now)
				}
				return Parted(ctx, tx, "acme", "nas", "part", c.rec)
			}); err != nil {
				t.Fatal(err)
			}
			w.want("whose ports are whose", `SELECT device_id, transport, port FROM own_ports ORDER BY 1, 2, 3`, c.want...)
		})
	}
}
