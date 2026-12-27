//go:build integration

package ingest

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/skeleton/gearworld"
)

// The list of a network with many devices is there within a second. One device is found and read as always, and then everything that the
// database has about it is copied for the others. Every second one is only found, and not read yet. It says nothing with the race
// detector, which makes everything slow, so it only runs with PANOPTES_GEAR_LIST=1.
func TestIntegrationGearListIsFast(t *testing.T) {
	if os.Getenv("PANOPTES_GEAR_LIST") == "" {
		t.Skip("PANOPTES_GEAR_LIST isn't set")
	}
	for _, devices := range []int{200, 2000} {
		t.Run(fmt.Sprint(devices), func(t *testing.T) {
			g := newRealGear(t)
			read := gearworld.OneOfMany(g, netip.MustParsePrefix("192.0.0.0/20"), "192.0.2.77")
			if len(read.Broken) > 0 || len(g.Gear()) == 0 {
				t.Fatalf("the first one isn't read: %v, %v", read.Broken, g.Gear())
			}
			g.copies(devices - 1)
			g.root(`ANALYZE`)
			var took []time.Duration
			for range 4 {
				start := time.Now()
				list, err := g.gear.ListGear(context.Background(), connect.NewRequest(&apiv1.ListGearRequest{ManagementNetworkId: g.networks["a"]}))
				if err != nil {
					t.Fatal(err)
				}
				if took = append(took, time.Since(start)); len(list.Msg.GetGear()) != devices {
					t.Fatalf("the list has %d devices, and there are %d", len(list.Msg.GetGear()), devices)
				}
			}
			start := time.Now()
			g.tends(g.now.Add(time.Minute))
			t.Logf("the list with %d devices took %v, and looking after them all %v", devices, took, time.Since(start))
			for _, d := range took[1:] { // the first one also plans its queries
				if d > time.Second {
					t.Errorf("it took %v", d)
				}
			}
		})
	}
}

// copies has everything about the only device there is n times more, each with IDs, addresses and an engine of its own.
func (g *realGear) copies(n int) {
	g.t.Helper()
	its := map[string]string{ // what a row says of it, and what the copy says instead
		"192.0.2.77":        `'192.0.' || CASE WHEN n / 250 < 2 THEN n / 250 ELSE n / 250 + 1 END || '.' || n % 250 + 1`,
		"00:11:d8:00:00:01": `'02:00:00:00:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0')`,
		"SN-core":           `'SN-' || n`,
		hex.EncodeToString([]byte("engine-core")): `encode(convert_to('engine-' || lpad(n::text, 4, '0'), 'UTF8'), 'hex')`,
	}
	tables := []string{"devices", "device_macs", "bindings", "addresses", "device_types", "engine_answers", "infrastructure_devices", "infrastructure_snmp", "infrastructure_state", "infrastructure_hardware", "infrastructure_addresses", "infrastructure_interfaces", "collection_coverage", "gear_tries"}
	for _, id := range g.query(g.t, `SELECT device_id AS a FROM devices UNION SELECT infrastructure_device_id FROM infrastructure_devices UNION SELECT binding_id::text FROM bindings UNION SELECT try_id FROM gear_tries`) {
		if id = strings.TrimSpace(id); id != "" {
			its[id] = fmt.Sprintf(`left('%s', -5) || 'Z' || lpad(n::text, 4, '0')`, id)
		}
	}
	for _, table := range tables {
		row := "to_jsonb(x)::text"
		for old, instead := range its {
			row = fmt.Sprintf(`replace(%s, '%s', %s)`, row, old, instead)
		}
		only := ""
		if strings.HasPrefix(table, "infrastructure_") || table == "gear_tries" || table == "collection_coverage" {
			only = " AND n % 2 = 0"
		}
		where := "true"
		if table == "collection_coverage" {
			where = "x.target_kind = 'device'"
		}
		columns := strings.Join(g.query(g.t, `SELECT column_name AS a FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND is_generated = 'NEVER' ORDER BY ordinal_position`, table), ", ")
		g.root(fmt.Sprintf(`BEGIN; SET LOCAL session_replication_role = replica;
			INSERT INTO %[1]s (%[6]s) SELECT %[6]s FROM (SELECT (jsonb_populate_record(NULL::%[1]s, (%[2]s)::jsonb)).* FROM %[1]s x, generate_series(1, %[3]d) n WHERE %[4]s%[5]s) q ON CONFLICT DO NOTHING; COMMIT`, table, row, n, where, only, columns))
	}
}
