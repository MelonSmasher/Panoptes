//go:build integration

package results

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// step is a step of a plan, and how many rows it had in its hands.
type step struct {
	Rows    float64 `json:"Actual Rows"`
	Loops   float64 `json:"Actual Loops"`
	Removed float64 `json:"Rows Removed by Filter"`
	Joined  float64 `json:"Rows Removed by Join Filter"`
	Checked float64 `json:"Rows Removed by Index Recheck"`
	Plans   []step
}

func (s step) work() float64 {
	sum := (s.Rows + s.Removed + s.Joined + s.Checked) * max(s.Loops, 1)
	for _, p := range s.Plans {
		sum += p.work()
	}
	return sum
}

// reader counts how many rows Postgres reads for each statement that goes through it.
type reader struct {
	pgx.Tx
	t     *testing.T
	reads map[string]int
}

func (r *reader) count(ctx context.Context, sql string, args []any) {
	r.t.Helper()
	word, _, _ := strings.Cut(strings.TrimSpace(sql), " ")
	if word != "SELECT" && word != "WITH" {
		return
	}
	var raw []byte
	if err := r.Tx.QueryRow(ctx, `EXPLAIN (ANALYZE, TIMING OFF, FORMAT JSON) `+sql, args...).Scan(&raw); err != nil {
		r.t.Fatalf("%s: %v", sql, err)
	}
	var plans []struct{ Plan step }
	if err := json.Unmarshal(raw, &plans); err != nil {
		r.t.Fatal(err)
	}
	r.reads[strings.Join(strings.Fields(sql), " ")] += int(plans[0].Plan.work())
}

func (r *reader) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	r.count(ctx, sql, args)
	return r.Tx.Exec(ctx, sql, args...)
}

func (r *reader) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	r.count(ctx, sql, args)
	return r.Tx.Query(ctx, sql, args...)
}

func (r *reader) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	r.count(ctx, sql, args)
	return r.Tx.QueryRow(ctx, sql, args...)
}

// These numbers are for reading: what's written isn't counted. And the 200 rows are for a device without any others in its range. Those are
// what the second half is about, with a range of 250.
//
// With 5,000 devices in an address space, what's kept about the blocks of one is found by its ID, and not by going through everybody's. That
// goes for a device that has others merged into it, too.
func TestIntegrationBlocksReadOnlyWhatsTheirs(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	const many = 5000
	analyze := func() { // only the owner may
		t.Helper()
		owner, err := pgx.Connect(t.Context(), w.ownerURL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
		if _, err := owner.Exec(t.Context(), `ANALYZE`); err != nil {
			t.Fatal(err)
		}
	}
	w.comes("d1", home, usualTwo)
	w.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT 'acme', 'many-' || n, 1, 'mac', 'active', $1::timestamptz, false, $1, $1, $1 FROM generate_series(1, $2::int) n`, w.now, many)
	w.exec(`INSERT INTO device_block_state (org_id, device_id, address_space_id, scanned_at, looked_at) SELECT 'acme', 'many-' || n, 'lan', $1::timestamptz, $1 FROM generate_series(1, $2::int) n`, w.now, many)
	w.exec(`INSERT INTO block_coverage (org_id, device_id, address_space_id, block_number, covered_to, covered_at) SELECT 'acme', 'many-' || n, 'lan', b, 65535, $1::timestamptz FROM generate_series(1, $2::int) n, generate_series(0, 6) b`, w.now, many)
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason, goes_first) SELECT 'acme', 'many-' || n, 'lan', $1::timestamptz + interval '1 day', 'scheduled', false FROM generate_series(1, $2::int) n`, w.now, many)
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'many-1', 'd1', $1)`, w.now)
	analyze()
	tx, err := dbtest.AppOf(w.pool).Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	for name, do := range map[string]func(r *reader) error{
		"loadCoverage":   func(r *reader) error { _, err := loadCoverage(t.Context(), r, "acme", "lan", "d1"); return err },
		"loadBlockState": func(r *reader) error { _, err := loadBlockState(t.Context(), r, "acme", "lan", "d1"); return err },
		"lockBlockState": func(r *reader) error { _, err := lockBlockState(t.Context(), r, "acme", "lan", "d1"); return err },
		"BlockProgress":  func(r *reader) error { _, err := BlockProgress(t.Context(), r, "acme", "d1", "lan", w.now); return err },
	} {
		r := &reader{Tx: tx, t: t, reads: map[string]int{}}
		if err := do(r); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for sql, n := range r.reads {
			if n > 200 {
				t.Errorf("%s reads %d rows for one device: %.300s", name, n, sql)
			}
		}
	}

	// What's in the same range has to be looked at for each of its devices: whether one of them is a machine, or hasn't been scanned yet.
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'big', 'hq', 'lan', 'e1', 'attached', '198.51.100.0/24', 'eth2')`)
	w.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		SELECT 'acme', 'big-' || n, 'lan', '198.51.100.0'::inet + n, 'many-' || n + 1, 1, $1::timestamptz, $1, '30 minutes' FROM generate_series(1, 250) n`, w.now)
	analyze()
	r := &reader{Tx: tx, t: t, reads: map[string]int{}}
	if _, err := BlockProgress(t.Context(), r, "acme", "many-5", "lan", w.now); err != nil {
		t.Fatal(err)
	}
	total := 0
	for sql, n := range r.reads {
		if total += n; n > 40000 { // about a hundred for each of them, counting every step of the plan
			t.Errorf("in a range with 250 devices, it reads %d rows: %.300s", n, sql)
		}
	}
	t.Logf("in a range with 250 devices, it reads %d rows for one of them", total)
}
