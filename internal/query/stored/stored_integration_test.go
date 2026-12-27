//go:build integration

package stored

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/query"
)

func all(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	rows, _ := pool.Query(t.Context(), `
		SELECT org_id || ' ' || search_id || ': ' || query || ' | ' || normalized || ' ' || meaning FROM saved_searches
		UNION ALL SELECT org_id || ' ' || search_id || ' ' || day || ': ' || normalized || ' ' || meaning FROM trend_search_queries
		UNION ALL SELECT org_id || ' ' || rule_id || ': ' || coalesce(checked_query, '-') || ' ' || checked_meaning FROM alert_rules
		UNION ALL SELECT org_id || ' tag ' || tag || ': ' || query || ' | ' || normalized || ' ' || meaning FROM tag_rules ORDER BY 1`)
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

func TestIntegrationUpdate(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	for _, org := range []string{"acme", "other"} {
		exec(`INSERT INTO organizations (org_id, name) VALUES ($1, $1)`, org)
		// The older version doesn't know that there's a meaning.
		exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ($1, 's', 's', '  nas  -port:22', 'nas -port:22 last_seen:<30d', true), ($1, 'plain', 'p', 'port:22', 'port:22', true)`, org)
		exec(`INSERT INTO trend_searches (org_id, search_id, filters, changed_at) VALUES ($1, 's', '{}', now())`, org)
		exec(`INSERT INTO trend_search_queries (org_id, search_id, day, normalized) VALUES ($1, 's', '2026-12-01', '"old one"'), ($1, 's', '2026-12-02', 'nas -port:22 last_seen:<30d')`, org)
		exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled, checked_query) VALUES ($1, 'r', 'r', 's', 'new', true, 'nas -port:22 last_seen:<30d'), ($1, 'never', 'n', 's', 'new', true, NULL)`, org)
		exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, meaning) VALUES ($1, 't', 'nas', 'nas ', 'nas', true, 1)`, org)
	}
	exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared, meaning) VALUES ('acme', 'today', 't', 'nas', 'nas', true, $1)`, query.Meaning)
	// Rewriting old words came to a meaning that was there already. Who has it by then has typed these the new way, or was upgraded
	// without that, and nothing happens to either.
	exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared, meaning) VALUES
		('acme', 'typed-since', 'ts', 'NOT ssh 192.0.2.10-31', '-ssh net:192.0.2.10/31,192.0.2.12/30,192.0.2.16/28', true, $1),
		('acme', 'upgraded-without', 'uw', 'NOT ssh', 'NOT ssh', true, $1)`, query.Meaning)
	// These are from before.
	exec(`INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared, meaning) VALUES ('acme', 'old-words', 'ow', 'NOT  -192.0.2.10-31', 'NOT -192.0.2.10-31', true, 3)`)
	exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled, checked_query, checked_meaning) VALUES ('acme', 'old-rule', 'or', 'old-words', 'new', true, 'NOT -192.0.2.10-31', 3)`)
	exec(`UPDATE saved_searches SET updated_at = '2026-01-01'`)

	now := fmt.Sprint(" ", query.Meaning)
	want := []string{
		"acme today: nas | nas" + now, // it was stored with the new meaning, and stays
		"acme typed-since: NOT ssh 192.0.2.10-31 | -ssh net:192.0.2.10/31,192.0.2.12/30,192.0.2.16/28" + now,
		"acme upgraded-without: NOT ssh | NOT ssh" + now,
		`acme old-words: not  -"192.0.2.10-31" | not -"192.0.2.10-31"` + now,
		`acme old-rule: not -"192.0.2.10-31"` + now,
	}
	for _, org := range []string{"acme", "other"} {
		want = append(want,
			org+" never: -"+now,
			org+" tag nas: service.text:nas  | service.text:nas"+now,
			org+" plain: port:22 | port:22"+now,
			org+" r: service.text:nas -port:22 last_seen:<30d"+now,
			org+` s 2026-12-01: service.text:"old one"`+now,
			org+" s 2026-12-02: service.text:nas -port:22 last_seen:<30d"+now,
			org+" s:   service.text:nas  -port:22 | service.text:nas -port:22 last_seen:<30d"+now,
		)
	}
	for i, updated := range []int{21, 0} {
		if n, err := Update(t.Context(), d.App); err != nil || n != updated {
			t.Fatalf("time %d: %d queries were updated, %v; want %d", i+1, n, err, updated)
		}
		got := strings.Split(all(t, d.App), "\n")
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("time %d: there are\n%s\nwant\n%s", i+1, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	var changed int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM saved_searches WHERE updated_at <> '2026-01-01'`).Scan(&changed); err != nil || changed != 0 {
		t.Errorf("%d searches look as if somebody had changed them, %v", changed, err)
	}

	// Either all queries of an organization are updated, or none.
	exec(`UPDATE saved_searches SET query = 'x', normalized = 'x', meaning = 1 WHERE search_id = 's'`)
	exec(`UPDATE alert_rules SET checked_query = 'x', checked_meaning = 1 WHERE rule_id = 'r'`)
	if _, err := d.Owner(t).Exec(t.Context(), `REVOKE UPDATE (checked_meaning) ON alert_rules FROM panoptes_app`); err != nil {
		t.Fatal(err)
	}
	before := all(t, d.App)
	if _, err := Update(t.Context(), d.App); err == nil {
		t.Error("it didn't notice that it couldn't write")
	}
	if after := all(t, d.App); after != before {
		t.Errorf("half of it was updated:\n%s", after)
	}
}

// A table with queries that isn't in the list would have them mean something else after an update, and nobody would notice.
func TestIntegrationEveryStoredQueryIsKnown(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	rows, _ := d.App.Query(t.Context(), `SELECT table_name || '.' || column_name FROM information_schema.columns
		WHERE table_schema = 'public' AND (column_name ~ '(^|_)(query|queries)$' OR column_name = 'normalized') ORDER BY 1`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"script_log.query", // what scripts have asked, which nobody asks again
	}
	for _, p := range places {
		want = append(want, p.table+"."+p.text)
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("queries are stored in %q, and the list has %q: add the others to places, or here if nobody runs them again", got, want)
	}
}
