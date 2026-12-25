//go:build integration

package results

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The settings page has to answer while somebody waits, in a large network too: 5,000 devices with a week of scans, and 300 of them
// printers. It takes a tenth of this limit on an idle machine.
func TestIntegrationEveryPortInALargeNetwork(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes over a minute to make up that network; PANOPTES_MEASURE=1 does")
	}
	t.Parallel()
	w := newWorld(t, Config{})
	for _, sql := range []string{
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) SELECT 'acme', 'r' || n, 'hq', 'lan', 'east', 'attached', ('10.0.' || n || '.0/24')::cidr, 'vlan' || n FROM generate_series(0, 49) n`,
		`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(0, 4999) n`,
		`INSERT INTO addresses (org_id, address_space_id, ip, generation) SELECT 'acme', 'lan', ('10.0.' || n / 100 || '.' || n % 100 + 1)::inet, 1 FROM generate_series(0, 4999) n WHERE $1::timestamptz IS NOT NULL`,
		`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval) SELECT 'acme', 'b' || n, 'lan', ('10.0.' || n / 100 || '.' || n % 100 + 1)::inet, 'd' || n, 1, $1, $1, '30 minutes' FROM generate_series(0, 4999) n`,
		`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
			SELECT 'acme', 'lan', ('10.0.' || n / 100 || '.' || n % 100 + 1)::inet, 'tcp', p, 1, 'd' || n, CASE p WHEN 9100 THEN '' ELSE 'http' END, '', 'w1', $1, $1, $1 FROM generate_series(0, 4999) n, unnest(ARRAY[22, 80, 443, 9100]) p WHERE p <> 9100 OR n % 16 = 0 AND n < 4800`,
		`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) VALUES ('acme', 'lan', '10.0.7.8', 'tcp', 502, 1, 'd707', 'modbus', '', 'w1', $1, $1, $1)`,
		`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', 'd' || n, 'lan', $1::timestamptz + interval '1 hour', 'scheduled' FROM generate_series(0, 4999) n`,
		`INSERT INTO enrichment_jobs (org_id, job_id, device_id, address_space_id, issued_at, start_before, job, finished_at, outcome, worker_id)
			SELECT 'acme', 'j' || n || '-' || d, 'd' || n, 'lan', $1::timestamptz - d * interval '23 hours', $1, '', $1::timestamptz - d * interval '23 hours' + interval '2 minutes', 'complete', 'w1' FROM generate_series(0, 4999) n, generate_series(1, 7) d`,
		`INSERT INTO enrichment_runs (org_id, job_id, run_id, parts, expected, outcome, worker_id, ended_at, looked, answered) SELECT org_id, job_id, 'r', '{0}', 1, 1, 'w1', finished_at, true, true FROM enrichment_jobs WHERE $1::timestamptz IS NOT NULL`,
	} {
		if !strings.Contains(sql, "$1") {
			w.exec(sql)
			continue
		}
		w.exec(sql, w.now)
	}
	w.exec(`ANALYZE`)
	begun := time.Now()
	var got *EveryPort
	if err := pgx.BeginTxFunc(t.Context(), dbtest.AppOf(w.pool), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		got, err = EveryPortNow(t.Context(), tx, "acme", w.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	took := time.Since(begun)
	t.Logf("5,000 devices took %s", took)
	if got.Printers.Total != 300 || got.Machines.Total != 1 || got.Neighbors < 90 || len(got.Estimates) != 1 {
		t.Errorf("%d printers, %d machines, %d neighbors, %+v", got.Printers.Total, got.Machines.Total, got.Neighbors, got.Estimates)
	}
	if took > 10*time.Second {
		t.Errorf("that took %s", took)
	}
}
