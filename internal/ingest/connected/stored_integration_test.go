//go:build integration

package connected

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// An address can have thousands of times in a year, and every hour, all addresses are looked up. That only reads the last few of each.
func TestIntegrationAYearOfTimes(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const addresses, times = 60, 3650
	now := time.Now().UTC().Truncate(time.Minute)
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO connections (org_id, mac, from_at, heard_until, until_at, or_earlier, or_later)
		SELECT 'acme', ('02:00:5e:00:00:' || lpad(to_hex(m), 2, '0'))::macaddr, at, at + interval '1 hour', at + interval '1 hour', false, false
		FROM generate_series(1, $2) m, LATERAL (SELECT $1::timestamptz - n * interval '144 minutes' AS at FROM generate_series(1, $3) n) x`, now, addresses, times)
	exec(`ANALYZE connections`)
	rows, err := pool.Query(t.Context(), `SELECT DISTINCT mac::text FROM connections`)
	if err != nil {
		t.Fatal(err)
	}
	var macs []string
	var since []time.Time
	for rows.Next() {
		var mac string
		if err := rows.Scan(&mac); err != nil {
			t.Fatal(err)
		}
		macs, since = append(macs, mac), append(since, now.Add(-tablesKept))
	}
	var plan []byte
	if err := pool.QueryRow(t.Context(), `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+storedSQL, "acme", macs, since).Scan(&plan); err != nil {
		t.Fatal(err)
	}
	type node struct {
		Relation string  `json:"Relation Name"`
		Type     string  `json:"Node Type"`
		Rows     float64 `json:"Actual Rows"`
		Loops    float64 `json:"Actual Loops"`
		Removed  float64 `json:"Rows Removed by Filter"`
		Hit      int     `json:"Shared Hit Blocks"`
		Read     int     `json:"Shared Read Blocks"`
		Plans    []node
	}
	var top []struct{ Plan node }
	if err := json.Unmarshal(plan, &top); err != nil {
		t.Fatal(err)
	}
	var probes, read float64
	var walk func(n node)
	walk = func(n node) {
		if n.Relation == "connections" {
			probes, read = probes+n.Loops, read+(n.Rows+n.Removed)*n.Loops
		}
		for _, p := range n.Plans {
			walk(p)
		}
	}
	walk(top[0].Plan)
	t.Logf("%d addresses with %d times each: %v probes, %v rows, %d pages", len(macs), times, probes, read, top[0].Plan.Hit+top[0].Plan.Read)
	// Two days have 20 of them, and then there's the one before.
	if probes > 2*addresses || read > 22*addresses {
		t.Errorf("it takes %v probes and reads %v rows of %d:\n%s", probes, read, addresses*times, plan)
	}
}
