//go:build integration

package inventory

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Property: comparing the history with everybody who had the addresses, all at once, says the same as looking each row up by
// itself.
func TestIntegrationPropertyPastWentAlong(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	pool, owner := d.App, d.Owner(t) // the application can't delete any history
	seed(t, pool)
	must(t, pool, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		SELECT $1, d, 1, 'mac', 'active', $2, false, $2, $2, $2 FROM unnest(ARRAY['from', 'to', 'of-from', 'of-to', 'else']) d`, org, start)
	must(t, pool, `INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ($1, 'of-from', 'from', $2), ($1, 'of-to', 'to', $2)`, org, start)
	first := number(t, seedOffset, 1)
	moved := 0
	for s := first; s < first+number(t, seedRounds, 6)*10; s++ {
		r := rand.New(rand.NewPCG(s, 5))
		for _, table := range []string{"bindings", "binding_history", "passive_service_history"} {
			must(t, owner, `DELETE FROM `+table+` WHERE org_id = $1`, org)
		}
		at := func() time.Time { return start.Add(time.Duration(r.IntN(60)) * time.Minute) }
		devices := []*string{nil}
		for _, d := range []string{"from", "to", "of-from", "of-to", "else"} {
			devices = append(devices, &d)
		}
		ips := []string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}
		open := map[string]bool{}
		for n := range 30 {
			ip, d, opened, closed := ips[r.IntN(3)], devices[r.IntN(len(devices))], at(), at()
			if closed.Before(opened) {
				opened, closed = closed, opened
			}
			last := opened.Add(time.Duration(r.Float64() * float64(closed.Sub(opened)))).Truncate(time.Second)
			reason := []string{"absent", "taken", "contested"}[r.IntN(3)]
			if r.IntN(2) == 0 {
				must(t, pool, `INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
					VALUES ($1, $2, 'lan', $3::text::inet, '{}', $4, $5, $6, $7, $8, '[]', '[]')`, org, "h"+string(rune('a'+n)), ip, d, opened, closed, reason, last)
				continue
			}
			var over *time.Time
			var why *string
			if d == nil || open[ip] || r.IntN(3) > 0 {
				over, why = &closed, &reason
			} else {
				open[ip] = true
			}
			must(t, pool, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, sources, relevant_until)
				VALUES ($1, $2, 'lan', $3::text::inet, $4, 0, $5, $6, $7, $8, '0', '[]', $6)`, org, "b"+string(rune('a'+n)), ip, d, opened, over, why, last)
		}
		for n := range 40 {
			last := at()
			must(t, pool, `INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
				VALUES ($1, $2, 'mdns', 'tcp', $3, '', 'lan', $4::text::inet, '', '{}', 'r1', $5, $5, $6, 'expired')`, org, *devices[1+r.IntN(len(devices)-1)], n, ips[r.IntN(3)], last, last.Add(time.Duration(r.IntN(30))*time.Minute))
		}
		list := func(sql string, args ...any) []int32 {
			t.Helper()
			rows, _ := pool.Query(t.Context(), sql, args...)
			out, err := pgx.CollectRows(rows, pgx.RowTo[int32])
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(out)
			return out
		}
		since := start.Add(20 * time.Minute)
		want := list(`SELECT x.port FROM passive_service_history x WHERE x.ended_at >= $4 AND `+WentAlong("x.last_seen"), org, "from", "to", since)
		got := list(PastWentAlong("passive_service_history", "true")+` RETURNING x.port`, org, "from", "to", since)
		if !slices.Equal(got, want) {
			t.Fatalf("seed %d: the rows %v went along, and one by one it's %v", s, got, want)
		}
		moved += len(got)
	}
	if moved == 0 {
		t.Error("nothing ever went along")
	}
}
