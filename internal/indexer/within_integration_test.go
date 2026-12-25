//go:build integration

package indexer

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	gocmp "github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/indexer/inventorytest"
)

// asText is everything that's known of some devices, whosever they are, in one order.
func asText(t *testing.T, devices []Device) string {
	t.Helper()
	text := func(v any) string {
		raw, err := json.MarshalIndent(v, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	out := ""
	for _, d := range devices {
		d.OrgID = ""
		slices.SortFunc(d.Names, func(a, b Name) int { return cmp.Compare(text(a), text(b)) })
		slices.SortFunc(d.Eyes, func(a, b Ref) int { return cmp.Compare(a.ID, b.ID) })
		slices.SortFunc(d.Bindings, func(a, b Binding) int { return cmp.Compare(text(a), text(b)) })
		slices.SortFunc(d.Locations, func(a, b Location) int { return cmp.Compare(text(a), text(b)) })
		slices.SortFunc(d.Services, func(a, b Service) int { return cmp.Compare(text(a), text(b)) })
		slices.Sort(d.Tags)
		out += text(d) + "\n"
	}
	return out
}

// Whoever may only see some address spaces sees what an inventory has that never had the others.
//
// The variables that try other seeds are those of TestIntegrationPropertyConverges.
func TestIntegrationPropertyWithin(t *testing.T) {
	t.Parallel()
	db := dbtest.New(t)
	public := db.Vulndata(t)
	for _, cve := range inventorytest.CVEs {
		exec(t, public, `INSERT INTO vuln_cves (cve_id, published_at, modified_at, status, description, severity, cwes, links, configurations, match_hash)
			VALUES ($1, $2, $2, 'Analyzed', '', 'high', '{}', '{}', '[]', '')`, cve, noon)
	}
	src := NewPostgres(db.App)
	offset, rounds := fromEnv(t, seedOffset, 0), fromEnv(t, seedRounds, 20)
	hidden := 0
	for seed := offset; seed < offset+rounds; seed++ {
		rnd := rand.New(rand.NewPCG(uint64(seed), 2))
		inv := inventorytest.Random(rnd)
		var some []string
		for _, space := range inv.Spaces {
			if rnd.IntN(2) == 0 {
				some = append(some, space)
			}
		}
		full, part := fmt.Sprintf("full%d", seed), fmt.Sprintf("part%d", seed)
		for org, spaces := range map[string][]string{full: inv.Spaces, part: some} {
			exec(t, db.App, `INSERT INTO organizations (org_id, name) VALUES ($1, $1)`, org)
			inv.Write(t, db.App, org, spaces)
		}
		keys := func(org string) (keys []Key) {
			for _, id := range inv.Devices {
				keys = append(keys, Key{org, id})
			}
			return keys
		}
		read := func(devices []Device, err error) string {
			t.Helper()
			if err != nil || len(devices) != len(inv.Devices) {
				t.Fatalf("seed %d: %d of %d devices, %v", seed, len(devices), len(inv.Devices), err)
			}
			return asText(t, devices)
		}
		all := read(src.Devices(t.Context(), keys(full)))
		if diff := gocmp.Diff(all, read(src.DevicesWithin(t.Context(), keys(full), inv.Spaces))); diff != "" {
			t.Fatalf("seed %d: somebody who may see every address space doesn't see everything (-want +got):\n%s", seed, diff)
		}
		want, got := read(src.Devices(t.Context(), keys(part))), read(src.DevicesWithin(t.Context(), keys(full), some))
		if diff := gocmp.Diff(want, got); diff != "" {
			t.Fatalf("seed %d: within %v of %v (-want +got):\n%s", seed, some, inv.Spaces, diff)
		}
		if got != all {
			hidden++
		}
	}
	if hidden < rounds/2 {
		t.Errorf("there was something to hide in only %d of %d inventories", hidden, rounds)
	}
}

// Without a limit, Postgres doesn't get to see any of the conditions. The indexer reads everything
// that way, and they'd make it several times slower.
func TestIntegrationNoLimitCostsNothing(t *testing.T) {
	t.Parallel()
	pool := inventory(t)
	for _, part := range parts {
		rows, err := pool.Query(t.Context(), "EXPLAIN (VERBOSE) "+unlimited(part.sql), []string{"acme"}, []string{"dev"})
		if err != nil {
			t.Fatal(err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		// What workers have found is added up either way, so that it isn't too much. And who announces themselves on a
		// port is found by their names.
		window := !strings.Contains(part.sql, "octet_length(service)") && !strings.Contains(part.sql, "announced_on_port")
		if plan := strings.Join(lines, "\n"); strings.Contains(plan, "NULL::text[]") || window && strings.Contains(plan, "WindowAgg") {
			t.Errorf("the plan still has a limit in it:\n%s", plan)
		}
	}
}
