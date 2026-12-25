package dbtest

import (
	"encoding/json"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Analyze gives Postgres its statistics about every table. It would get around to that by itself at some
// point, or not, and what it does for a query can depend on them.
func (d *DB) Analyze(t testing.TB) {
	t.Helper()
	if _, err := d.Owner(t).Exec(t.Context(), `ANALYZE`); err != nil {
		t.Fatal(err)
	}
}

// Work returns how many rows Postgres takes into its hands for a query, in all of its steps together. A
// query that compares everything with everything stands out by that on any machine, and long before it
// takes long. The query runs, so it had better only read.
func Work(t testing.TB, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var raw []byte
	if err := pool.QueryRow(t.Context(), `EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) `+sql, args...).Scan(&raw); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	var plans []struct{ Plan planNode }
	if err := json.Unmarshal(raw, &plans); err != nil {
		t.Fatal(err)
	}
	return int(plans[0].Plan.work())
}

// planNode is a step of a query, as Postgres explains it.
type planNode struct {
	Rows          float64    `json:"Actual Rows"`
	Loops         float64    `json:"Actual Loops"`
	Filtered      float64    `json:"Rows Removed by Filter"`
	NotJoined     float64    `json:"Rows Removed by Join Filter"`
	NotInTheIndex float64    `json:"Rows Removed by Index Recheck"`
	Plans         []planNode `json:"Plans"`
}

func (n planNode) work() float64 {
	sum := (n.Rows + n.Filtered + n.NotJoined + n.NotInTheIndex) * n.Loops
	for _, p := range n.Plans {
		sum += p.work()
	}
	return sum
}
