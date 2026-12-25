//go:build integration

package inventory

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The absence rules ask for the runs around some networks, each since another time.
func TestIntegrationRunsNearby(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	seed(t, pool)
	at := func(hour int) time.Time { return start.Add(time.Duration(hour) * time.Hour) }
	add := func(id, method, target, space, cidr string, hour int, more ...string) {
		t.Helper()
		must(t, pool, `INSERT INTO collection_runs (org_id, eye_id, snapshot_id, method, target_kind, target, address_space_id, cidr, started_at, completed_at, counted_from, counted_until, complete, received_at,
				config_version, rows, lists_dropped)
			VALUES ('acme', 'east', $1, $2, 'range', $3, $4, $5::text::cidr, $6, $7, $6, $7, true, $7, 1, 1, $8)`,
			id, method, target, space, cidr, at(hour), at(hour).Add(time.Minute), slices.Contains(more, "dropped"))
	}
	for _, x := range []struct {
		hour int
		name string
	}{{1, "early"}, {5, "late"}} {
		add("office "+x.name, "arp_sweep", "office", "lan", "192.0.2.0/24", x.hour)
		add("half "+x.name, "arp_refresh", "half", "lan", "192.0.2.128/25", x.hour)
		add("all "+x.name, "ip_sweep", "all", "lan", "192.0.0.0/16", x.hour)
		add("annex "+x.name, "ip_sweep", "annex", "lan", "198.51.100.0/24", x.hour)
		add("lab "+x.name, "arp_sweep", "lab", "lab", "192.0.2.0/24", x.hour)
	}
	add("names", "reverse_dns", "office", "lan", "192.0.2.0/24", 5)
	add("without its lists", "arp_sweep", "office", "lan", "192.0.2.0/24", 6, "dropped")

	near := func(prefix string, hour int) absence.Near {
		return absence.Near{Space: "lan", Prefix: netip.MustParsePrefix(prefix), Since: at(hour)}
	}
	for _, tt := range []struct {
		name string
		near []absence.Near
		want string
	}{
		{"nothing", nil, ""},
		{"one network, since long ago", []absence.Near{near("192.0.2.0/24", 0)}, "all early, all late, half early, half late, office early, office late"},
		{"since later", []absence.Near{near("192.0.2.0/24", 3)}, "all late, half late, office late"},
		{"since a run ended", []absence.Near{{Space: "lan", Prefix: netip.MustParsePrefix("198.51.100.0/24"), Since: at(1).Add(time.Minute)}}, "annex early, annex late"},
		{"each since another time", []absence.Near{near("192.0.3.0/24", 3), near("198.51.100.0/24", 0)}, "all late, annex early, annex late"},
		{"two in the same range", []absence.Near{near("192.0.3.0/24", 3), near("192.0.4.0/24", 0)}, "all early, all late"},
		{"where nobody looks", []absence.Near{near("203.0.113.0/24", 0)}, ""},
	} {
		if err := New(pool, Config{}).Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			runs, err := tx.Absence(at(10)).Runs(ctx, org, tt.near)
			got := each(runs, func(r absence.Run) string { return r.ID })
			slices.Sort(got)
			if s := strings.Join(got, ", "); s != tt.want {
				t.Errorf("%s: got %q, want %q", tt.name, s, tt.want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}
