//go:build integration

package ingest

import (
	"context"
	"fmt"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// How long it takes to load the neighbors of all switches, which happens whenever one of them is read. Each has 70 ports, eight
// neighbors that are read too, and six phones that only say that they're a bridge, on ports with 200 addresses each.
// Run by itself: PANOPTES_MEASURE=1.
func TestIntegrationNeighborsOfManySwitches(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes a while, and only measures")
	}
	for _, many := range []int{140, 1000} {
		t.Run(fmt.Sprint(many), func(t *testing.T) {
			w := newWorld(t)
			for _, sql := range []string{
				`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
					SELECT 'acme', 'gear-'||n, 1, 'infrastructure', 'active', now(), false, now(), now(), now() FROM generate_series(1, $1::int) n
					UNION ALL SELECT 'acme', 'phone-'||n||'-'||p, 1, 'mac', 'active', now(), false, now(), now(), now() FROM generate_series(1, $1::int) n, generate_series(1, 6) p`,
				`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
					SELECT 'acme', device_id, CASE kind WHEN 'mac' THEN 'VoIP phone' ELSE 'switch' END, 0.9, 'x', '[]', 1, now() FROM devices WHERE $1::int > 0`,
				`INSERT INTO device_macs (org_id, mac, device_id)
					SELECT 'acme', ('00:00:5e:'||lpad(to_hex(n / 256), 2, '0')||':'||lpad(to_hex(n % 256), 2, '0')||':'||lpad(to_hex(p), 2, '0'))::macaddr, 'phone-'||n||'-'||p FROM generate_series(1, $1::int) n, generate_series(1, 6) p`,
				`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
					SELECT 'acme', 'sw-'||n, 'sw-'||n, '198.18.0.0'::inet + n, 'hq', 'lan', 'east', 'gear-'||n FROM generate_series(1, $1::int) n`,
				`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, answered_at, neighbors_at, forwarding_at, interfaces_at, baseline_until)
					SELECT 'acme', 'sw-'||n, 'sw-'||n, now(), now(), now(), now(), now() - interval '3 days' FROM generate_series(1, $1::int) n`,
				`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac, role)
					SELECT 'acme', 'sw-'||n, '0/'||p, p, 6, true, ('02:00:5e:'||lpad(to_hex(n / 256), 2, '0')||':'||lpad(to_hex(n % 256), 2, '0')||':'||lpad(to_hex(p), 2, '0'))::macaddr, 'edge'
					FROM generate_series(1, $1::int) n, generate_series(1, 70) p`,
				`INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_by, link_basis, first_read)
					SELECT 'acme', infrastructure_device_id, name, 'up', 'up', now() - interval '3 days', 'first', now() - interval '3 days' FROM infrastructure_interfaces WHERE $1::int > 0`,
				`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, mac, system_name, capabilities, addresses, first_seen, last_seen, current, remote_device_id)
					SELECT 'acme', 'sw-'||n, '0/'||(60 + p), 'lldp', 'sw-'||o, '0/1', ('02:00:5e:'||lpad(to_hex(o / 256), 2, '0')||':'||lpad(to_hex(o % 256), 2, '0')||':01')::macaddr, 'sw-'||o, '{bridge}'::text[], ARRAY['198.18.0.0'::inet + o],
						now() - interval '3 days', now(), true, 'sw-'||o FROM (SELECT n, p, 1 + (n * p) % $1::int AS o FROM generate_series(1, $1::int) n, generate_series(1, 8) p) x
					UNION ALL SELECT 'acme', 'sw-'||n, '0/'||p, 'lldp', 'phone-'||n||'-'||p, '1', ('00:00:5e:'||lpad(to_hex(n / 256), 2, '0')||':'||lpad(to_hex(n % 256), 2, '0')||':'||lpad(to_hex(p), 2, '0'))::macaddr, 'phone', '{bridge}'::text[],
						ARRAY['198.19.0.0'::inet + n * 8 + p], now() - interval '3 days', now(), true, NULL FROM generate_series(1, $1::int) n, generate_series(1, 6) p`,
				`INSERT INTO forwarding_polls (org_id, infrastructure_device_id, context, polled_at, received_at) SELECT 'acme', 'sw-'||n, '', now(), now() FROM generate_series(1, $1::int) n`,
				`INSERT INTO forwarding_runs (org_id, infrastructure_device_id, mac, vlan, port, first_at)
					SELECT 'acme', 'sw-'||n, ('00:00:5e:'||lpad(to_hex(n / 256), 2, '0')||':'||lpad(to_hex(n % 256), 2, '0')||':'||lpad(to_hex(p), 2, '0'))::macaddr, 1, '0/'||p, now() - interval '2 days' FROM generate_series(1, $1::int) n, generate_series(1, 6) p
					UNION ALL SELECT 'acme', 'sw-'||n, ('02:01:5e:'||lpad(to_hex(p), 2, '0')||':'||lpad(to_hex(h / 256), 2, '0')||':'||lpad(to_hex(h % 256), 2, '0'))::macaddr, 1, '0/'||p, now() - interval '2 days'
						FROM generate_series(1, $1::int) n, generate_series(1, 6) p, generate_series(1, 200) h`,
			} {
				w.exec(t, sql, many)
			}
			w.exec(t, `ANALYZE`)
			i := w.ingest(t, Config{})
			var loads, whole []time.Duration
			for range 12 {
				if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
					network, err := loadNetwork(ctx, tx, "acme")
					if err != nil {
						return err
					}
					at := time.Now()
					s := newSwitches(tx, "acme", network, i.engineFor(network), newEvidence("acme", at, network, &i.cfg, nil))
					if err := s.loadLinks(ctx, map[string]int{}, nil, topology.NewResolver([]topology.Identity{})); err != nil {
						return err
					}
					loads = append(loads, time.Since(at))
					s.forwarded["sw-1"], s.forwardedAt["sw-1"] = true, at
					at = time.Now()
					err = s.rewire(ctx)
					whole = append(whole, time.Since(at))
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			for what, list := range map[string][]time.Duration{"loading the neighbors": loads[2:], "all of the wiring": whole[2:]} {
				slices.Sort(list)
				t.Logf("%d switches, %s: median %v, max %v. Once for each in 300 s: %.0f%% of a core", many, what, list[len(list)/2], list[len(list)-1], list[len(list)/2].Seconds()*float64(many)/3)
			}
			w.want(t, "the phones are known", `SELECT count(*) AS a FROM infrastructure_neighbors WHERE remote_device_id IS NULL`, fmt.Sprint(many*6))
		})
	}
}
