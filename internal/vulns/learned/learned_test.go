//go:build integration

package learned

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Two services of a device get another name. One of them was news already, and only that one stays. If writing fails, nothing is taken back.
func TestIntegrationWrite(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).Vulndata(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'd1', 1, 'mac', 'active', $1, false, $1, $1, $1)`, now)
	exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b1', 'lan', '192.0.2.1', 'd1', 1, $1, $1, '30 minutes')`, now)
	for _, port := range []int{80, 443} {
		exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, service, worker_id, first_seen, since, last_seen)
			VALUES ('acme', 'lan', '192.0.2.1', 'tcp', $1, 1, 'd1', '', 'w1', $2, $2, $2)`, port, now)
	}
	exec(`DELETE FROM vuln_queue`)
	exec(`DELETE FROM vuln_news WHERE what NOT LIKE '% 443'`)

	places := []string{"lan 192.0.2.1 tcp 80", "lan 192.0.2.1 tcp 443"}
	change := func(tx pgx.Tx, name string) error {
		_, err := tx.Exec(t.Context(), `UPDATE active_services SET cpes = ARRAY[$1]`, name)
		return err
	}
	broken := errors.New("it can't be written")
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		return Write(t.Context(), tx, "acme", places, func() error { return errors.Join(change(tx, "x"), broken) })
	}); !errors.Is(err, broken) {
		t.Fatalf("a write that fails ends with %v", err)
	}
	if err := pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		return Write(t.Context(), tx, "acme", places, func() error { return change(tx, "cpe:2.3:a:grafana:grafana:12.0.2:*:*:*:*:*:*:*") })
	}); err != nil {
		t.Fatal(err)
	}
	var news, queue string
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT string_agg(what, ', ' ORDER BY what) FROM vuln_news),
		(SELECT string_agg(device_id || ' ' || rematch || ' ' || renewed || ' ' || baseline, ', ') FROM vuln_queue)`).Scan(&news, &queue); err != nil {
		t.Fatal(err)
	}
	if news != "lan 192.0.2.1 tcp 443" || queue != "d1 true true false" {
		t.Errorf("the news are %q, and the queue is %q", news, queue)
	}
}
