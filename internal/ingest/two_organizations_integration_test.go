//go:build integration

package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

const neighbor = "neighbor"

// theirs is a message as the neighbor's eye would send it: with the IDs of the neighbor, and the same content.
func theirs(env *envelopev1.Envelope) *envelopev1.Envelope {
	env = proto.CloneOf(env)
	ids := map[protoreflect.Name]bool{"site_id": true, "producer_id": true, "range_id": true, "address_space_id": true, "infrastructure_device_id": true}
	var visit func(m protoreflect.Message)
	visit = func(m protoreflect.Message) {
		m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			switch {
			case f.Kind() == protoreflect.StringKind && ids[f.Name()] && !f.IsList():
				m.Set(f, protoreflect.ValueOfString("n"+v.String()))
			case f.Message() != nil && f.IsList():
				for i := range v.List().Len() {
					visit(v.List().Get(i).Message())
				}
			case f.Message() != nil && !f.IsMap():
				visit(v.Message())
			}
			return true
		})
	}
	visit(env.ProtoReflect())
	env.Producer.OrgId = neighbor
	return env
}

func theirsOf(envs []*envelopev1.Envelope) (list []*envelopev1.Envelope) {
	for _, env := range envs {
		list = append(list, theirs(env))
	}
	return list
}

// labels are what to call devices, bindings and the like instead of their IDs, which are made up as it goes.
func (w *world) labels(t testing.TB) *strings.Replacer {
	t.Helper()
	pairs := map[string]string{}
	for _, row := range w.query(t, `SELECT device_id AS a, concat_ws('/', kind, to_char(first_seen, 'HH24:MI:SS.US'),
			(SELECT string_agg(m.mac::text, '+' ORDER BY m.mac) FROM device_macs m WHERE m.device_id = d.device_id),
			(SELECT string_agg(host(b.ip) || '@' || to_char(b.opened_at, 'HH24:MI:SS.US'), '+' ORDER BY b.ip, b.opened_at) FROM bindings b WHERE b.device_id = d.device_id)) AS b FROM devices d`) {
		id, name, _ := strings.Cut(row, " ")
		pairs[id] = "device(" + name + ")"
	}
	for _, row := range w.query(t, `SELECT binding_id AS a, concat_ws('/', address_space_id, host(ip), mac, to_char(opened_at, 'HH24:MI:SS.US')) AS b FROM bindings`) {
		id, name, _ := strings.Cut(row, " ")
		pairs[id] = "binding(" + name + ")"
	}
	var list []string
	for _, id := range slices.Sorted(maps.Keys(pairs)) {
		list = append(list, id, pairs[id])
	}
	return strings.NewReplacer(list...)
}

// everythingHere is what the inventory comes to, apart from IDs that are made up, and from when rows were written.
var everythingHere = []string{
	"(SELECT device_id, kind, status, status_at, randomized, site_id, first_seen, last_seen, last_confirmed_alive, conflicts, merged_into FROM devices)",
	"(SELECT ip, mac, earlier_macs, device_id, generation, opened_at, closed_at, close_reason, contested, last_bound, last_observed, seen, sources FROM bindings)",
	"(SELECT type, occurred_at, device_id, baseline FROM events)",
	"device_macs", "device_aliases", "device_days", "device_names", "device_name_history", "addresses", "address_answers", "sightings", "arp_sweeps", "arp_coverage",
	"dhcp_clients", "dhcp_segments", "dhcp_servers", "dhcp_askers", "passive_services", "passive_service_history", "responders", "overheard", "virtual_gateways",
	"collection_coverage", "collection_gaps", "address_links", "address_probes", "address_disputes", "unsettled_addresses",
	"(SELECT kind, eye_id, target, devices, addresses, refused, at_home FROM newcomer_budgets)", "(SELECT reporter, eye_id, range_id, address_space_id, cidr, on_link, posted_from, posted_until FROM watch_posts)",
	"(SELECT mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current FROM locations)", "(SELECT mac, vlan, infrastructure_device_id, port, first_at, last_at FROM forwarding_runs)",
	"(SELECT infrastructure_device_id, name, role, role_reason, leads_to FROM infrastructure_interfaces)", "infrastructure_neighbors", "eye_neighbors", "port_states",
	"(SELECT subject, latest_only FROM outbox)",
}

func (w *world) here(t *testing.T) []string {
	t.Helper()
	names := w.labels(t)
	list := w.dump(t, everythingHere)
	for i := range list {
		list[i] = names.Replace(list[i])
	}
	return list
}

// boxes are what an organization polls in a whole story.
func boxes() *lan {
	net := newLAN()
	net.add("core", 1)
	net.add("edge", 2)
	router := net.add("router", 3)
	router.serves, router.cache = "198.51.100.1", map[string]string{}
	net.add("attic", 4).says = nil // it speaks no LLDP, so only the tables of the others show where it is
	return net
}

var boxNames = []string{"attic", "core", "edge", "router"}

// whole is a story with eyes and switches, in which most things happen that ingest knows about. The neighbor's
// switches have the same MAC addresses, and call themselves something else, and their cables are in other ports.
func (w *world) whole(t *testing.T, r *rand.Rand, n int, neighbors bool) []*envelopev1.Envelope {
	t.Helper()
	all := w.anything(r, n)
	net, uplink := boxes(), 1
	router := net.boxes["router"]
	if neighbors {
		uplink = 7
		for name, b := range net.boxes {
			b.calls = "their-" + name
		}
		// What's a host here is a switch's own there.
		net.boxes["core"].claims = [][2]string{{macA, ""}, {macC, ""}}
	}
	net.connect("core", 9-uplink, "attic", 1)
	net.connect("core", uplink, "edge", uplink)
	net.connect("core", uplink+1, "router", uplink)
	macs := []string{macA, macB, macC}
	for k := range 3 {
		for _, m := range macs {
			net.plug(m, []string{"attic", "core", "edge"}[r.IntN(3)], 3+r.IntN(4), 30)
		}
		router.cache[fmt.Sprintf("198.51.100.%d", 10+r.IntN(4))] = macs[r.IntN(len(macs))]
		at := w.at(float64(60 + 120*k + r.IntN(60)))
		all = append(all, net.read(t, w, at, boxNames...)...)
		// Some that are where they say they are, or nobody would believe what services they have.
		at = w.at(float64(30 + 120*k + r.IntN(20)))
		all = append(all, w.sweep(at, macA+" 192.0.2.10", macB+" 192.0.2.11"))
		all = append(all, w.dhcp(at.Add(3*time.Minute), request, macA, func(d *envelopev1.DhcpEvent) {
			d.Hostname, d.VendorClass = proto.String(fmt.Sprintf("host-%d", r.IntN(9))), proto.String(fmt.Sprintf("class-%d", r.IntN(9)))
		}))
		// A client that nobody else has heard of has to wait until it's known. Only the neighbor's asks for an address.
		stranger := fmt.Sprintf("00:00:5e:00:53:7%d", k)
		if neighbors {
			all = append(all, w.dhcp(at.Add(-10*time.Minute), request, stranger, func(d *envelopev1.DhcpEvent) { d.Hostname = proto.String("theirs") }))
		} else {
			all = append(all, w.arp(at.Add(5*time.Minute), stranger, fmt.Sprintf("192.0.2.%d", 70+k)))
		}
		// Somebody says that a virtual gateway has an address.
		gateway := w.arp(at.Add(4*time.Minute), fmt.Sprintf("00:00:5e:00:01:1%d", k), fmt.Sprintf("192.0.2.%d", 80+k))
		gateway.GetPassive().Source.Mac = hw(macB)
		all = append(all, gateway)
		for n, mac := range []string{macA, macB} {
			ip := fmt.Sprintf("192.0.2.%d", 10+n)
			all = append(all, w.mdns(at.Add(2*time.Minute), mac, ip, srv(uint32(630+r.IntN(2)), 120), txt("x"), host(ip)))
		}
	}
	slices.SortStableFunc(all, func(a, b *envelopev1.Envelope) int {
		return a.GetCreatedAt().AsTime().Compare(b.GetCreatedAt().AsTime())
	})
	return all
}

// Property: whatever the eyes of another organization say, about the same addresses and the same MAC addresses, and at
// the same time, changes nothing here.
func TestIntegrationPropertyTwoOrganizations(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 1); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(s, 0x74776f))
			// The stories are written in a world of their own, so that they're the same in all of them.
			script := newWorldOn(t, dbtest.New(t))
			ours, others := script.whole(t, r, 120, false), script.whole(t, r, 120, true)
			for i, env := range others {
				others[i] = theirs(env)
			}
			var alone []string
			for _, visitors := range [][]*envelopev1.Envelope{nil, others} {
				d := dbtest.New(t)
				if visitors != nil {
					d = dbtest.NewBeside(t, dbtest.OwnIDs)
				}
				w := newWorldOn(t, d)
				w.start = script.start
				boxes().registerAt(t, w, w.start, boxNames...)
				if visitors != nil {
					d.MoveOut(t)
					w.tellApart(t)
				}
				here := w.both(t, rand.New(rand.NewPCG(s, 1)), ours, visitors)
				if visitors == nil {
					alone = here
					continue
				}
				sameFacts(t, "next to another organization", alone, here)
			}
		})
	}
}

// tellApart gives the neighbor settings that would change everything here.
func (w *world) tellApart(t *testing.T) {
	t.Helper()
	for _, sql := range []string{
		`INSERT INTO exclusions (org_id, exclusion_id, cidr) VALUES ('neighbor', 'n1', '192.0.2.10'), ('neighbor', 'n2', '198.51.100.10')`,
		`INSERT INTO owned_networks (org_id, cidr) VALUES ('neighbor', '0.0.0.0/0')`,
	} {
		if _, err := w.pool.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
}

// both has ingest work on two stories at the same time, with everything that it does now and then. It returns what
// that comes to here, at some times.
func (w *world) both(t *testing.T, r *rand.Rand, ours, visitors []*envelopev1.Envelope) (here []string) {
	t.Helper()
	now := w.start
	i := w.ingest(t, Config{DHCPSightings: 2, Now: func() time.Time { return now }})
	steps := []step{i.syncCoverage, i.passTime, i.expireServices, i.noticeQuiet, i.reviewSwitches, i.expireDevices, i.tidy, i.dropLists, i.tidySwitches, i.countAtHome,
		func(ctx context.Context, org string, now time.Time) error {
			return i.store.Archive(ctx, identity.OrgID(org), now)
		}}
	due := func(until time.Time) {
		now = until
		if err := i.tick(t.Context(), now, steps); err != nil {
			t.Fatal(err)
		}
	}
	note := func(when string) {
		for _, line := range w.here(t) {
			here = append(here, when+": "+line)
		}
	}
	due(w.at(-1))
	give := func(org string, envs []*envelopev1.Envelope) {
		if len(envs) == 0 {
			return
		}
		w.deliverTo(t, i, org, envs...)
	}
	busy, half := visitors != nil, len(ours)/2
	for len(ours) > 0 {
		n := 1 + r.IntN(min(len(ours), 12))
		until := ours[n-1].GetCreatedAt().AsTime()
		m := 0
		for m < len(visitors) && !visitors[m].GetCreatedAt().AsTime().After(until) {
			m++
		}
		// The neighbor always comes first.
		give(neighbor, visitors[:m])
		give("acme", ours[:n])
		ours, visitors = ours[n:], visitors[m:]
		if r.IntN(3) == 0 {
			due(until.Add(time.Minute))
		}
		if half > 0 && len(ours) <= half {
			half = 0
			note("halfway")
		}
	}
	note("at the end")
	// It counts for nothing if one of them had nothing to do.
	const services = "(SELECT org_id FROM passive_services UNION ALL SELECT org_id FROM passive_service_history)"
	for _, table := range []string{"bindings", "device_macs", "events", "dhcp_clients", services, "locations", "infrastructure_neighbors", "watch_posts"} {
		var n, there int
		if err := w.pool.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE org_id = 'acme'), count(*) FILTER (WHERE org_id = 'neighbor') FROM `+table).Scan(&n, &there); err != nil || n == 0 || busy && there == 0 {
			t.Errorf("of %s, there are %d here and %d there, %v", table, n, there, err)
		}
	}
	for _, later := range []time.Duration{time.Hour, 26 * time.Hour, 40 * 24 * time.Hour, 400 * 24 * time.Hour} {
		due(now.Add(later))
		note(later.String() + " after that")
	}
	return here
}

// all returns every row of an organization, and how many there are in each table.
func (w *world) all(t *testing.T, org string) (list []string, counts map[string]int) {
	t.Helper()
	collect := func(sql string, args ...any) []string {
		rows, _ := w.pool.Query(t.Context(), sql, args...)
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	counts = map[string]int{}
	for _, table := range collect(`SELECT c.relname::text FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'org_id'
		WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p') AND NOT c.relispartition
			AND has_table_privilege(c.oid, 'SELECT') ORDER BY 1`) { // the application can't read what was deleted
		for _, r := range collect(`SELECT to_jsonb(x)::text FROM `+table+` x WHERE org_id = $1`, org) {
			list = append(list, table+" "+r)
			counts[table]++
		}
	}
	return list, counts
}

// An eye can name whatever it likes in its messages. If it's another organization's address space, range or switch,
// that one doesn't change, and nothing of it gets in here.
func TestIntegrationAnEyeThatNamesOthersThings(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.OwnIDs)
	w := newWorldOn(t, d)
	boxes().registerAt(t, w, w.start, boxNames...)
	i := w.ingest(t, Config{DHCPSightings: 2})
	d.MoveOut(t)
	all := w.whole(t, rand.New(rand.NewPCG(1, 0x74776f)), 200, false)
	for some := range slices.Chunk(all[:len(all)/2], 10) {
		w.deliverTo(t, i, neighbor, theirsOf(some)...)
	}
	before, _ := w.all(t, neighbor)
	refused := 0
	for _, env := range all {
		named := theirs(env)
		named.Producer = env.GetProducer() // it is who it is: the message bus sees to that
		for _, d := range w.deliver(t, i, named) {
			if d.refused != nil {
				refused++
			}
		}
	}
	after, _ := w.all(t, neighbor)
	sameFacts(t, "what the other organization has", before, after)
	if refused < len(all)/2 {
		t.Errorf("only %d of %d messages were refused", refused, len(all))
	}
	here, _ := w.all(t, "acme")
	names := regexp.MustCompile(`"n(lan|office|annex|attic|core|edge|router)"`)
	for _, row := range here {
		if found := names.FindString(row); found != "" {
			t.Errorf("%s got in here: %.300s", found, row)
		}
	}
}

// Whatever ingest ends, forgets or puts away here, however late it is, the other organization keeps everything
// that it has. Its rows are as old as ours.
func TestIntegrationTidyingUpLeavesOthersAlone(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.OwnIDs)
	w := newWorldOn(t, d)
	boxes().registerAt(t, w, w.start, boxNames...)
	d.MoveOut(t)
	now := w.start
	i, err := New(w.pool, newBus(t).connect(t), Config{DHCPSightings: 2, Now: func() time.Time { return now }}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	steps := []step{i.syncCoverage, i.passTime, i.expireServices, i.noticeQuiet, i.reviewSwitches, i.expireDevices, i.tidy, i.dropLists, i.tidySwitches, i.countAtHome, i.forgetCharges}
	all := w.whole(t, rand.New(rand.NewPCG(1, 0x74776f)), 200, true)
	for len(all) > 0 {
		n := min(len(all), 10)
		now = all[n-1].GetCreatedAt().AsTime()
		w.deliverTo(t, i, neighbor, theirsOf(all[:n])...)
		all = all[n:]
	}
	for _, step := range steps[:5] {
		if err := step(t.Context(), neighbor, now); err != nil {
			t.Fatal(err)
		}
	}
	// What doesn't come up in the story.
	for _, sql := range []string{
		`INSERT INTO address_links (org_id, address_space_id, ip, link, answered_at) VALUES ('neighbor', 'nlan', '2001:db8::7', 'net 192.0.2.0/24', $1)`,
		`INSERT INTO device_older_days (org_id, device_id, days) SELECT org_id, min(device_id), ARRAY[$1::timestamptz::date] FROM devices WHERE org_id = 'neighbor' GROUP BY 1`,
		`INSERT INTO dhcp_askers (org_id, mac, observed_at, eye_id, interface, address_space_id, site_id, received_at, baseline, source_mac, event)
			VALUES ('neighbor', '00:00:5e:00:53:77', $1, 'neast', 'vlan30', 'nlan', 'nhq', $1, false, '00:00:5e:00:53:77', '')`,
		`INSERT INTO eye_charges (org_id, eye_id, received_ns, seq) VALUES ('neighbor', 'neast', extract(epoch FROM $1::timestamptz)::bigint * 1000000000, 7)`,
		`INSERT INTO eye_usage (org_id, eye_id, pool, hour, bytes) VALUES ('neighbor', 'neast', '', date_trunc('hour', $1::timestamptz), 7) ON CONFLICT DO NOTHING`,
		`INSERT INTO eye_pauses (org_id, eye_id, paused_from, paused_until, pool) VALUES ('neighbor', 'neast', $1, $1::timestamptz + interval '1 minute', '')`,
		`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, first_seen, last_seen) VALUES ('neighbor', 'neast', 'vlan30', 'lldp', 'switch', '7', $1, $1)`,
		`INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, skipped, sweep_interval)
			VALUES ('neighbor', 'nformer', $1::timestamptz - interval '1 hour', $1, 'nlan', '203.0.113.0/24', '{}', '30 minutes')`,
		`UPDATE router_listings SET last_at = first_at, end_at = $1::timestamptz + interval '1 day' WHERE org_id = 'neighbor'`,
		`UPDATE infrastructure_neighbors SET current = $1::timestamptz IS NULL WHERE org_id = 'neighbor'`,
		`UPDATE collection_runs SET skipped = '{192.0.2.7/32}', lists_dropped = $1::timestamptz IS NULL WHERE org_id = 'neighbor'`,
		`UPDATE port_states SET missing_since = $1 WHERE org_id = 'neighbor'`,
		`INSERT INTO port_changes (org_id, infrastructure_device_id, port, month, at, unsure, what) VALUES ('neighbor', 'ncore', '0/1', date_trunc('month', $1::timestamptz)::date, '{7}', '{0}', '{1}')`,
		`INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, since, last_seen) VALUES ('neighbor', 'nlan', 'reflector', '00:00:5e:00:53:77', 'neast', 'vlan30', $1, $1)`,
		`INSERT INTO address_askers (org_id, address_space_id, ip, mac, asked_on) VALUES ('neighbor', 'nlan', '192.0.2.50', '00:00:5e:00:53:77', $1::timestamptz::date)`,
		`INSERT INTO dhcp_gateways (org_id, eye_id, interface, ip, named_on) VALUES ('neighbor', 'neast', 'vlan30', '192.0.2.1', $1::timestamptz::date) ON CONFLICT DO NOTHING`,
		`INSERT INTO dhcp_given (org_id, eye_id, interface, server, network, what, ip, given_on) SELECT org_id, eye_id, interface, server, '192.0.2.0/24', 'dns', '192.0.2.53', $1::timestamptz::date FROM dhcp_servers WHERE org_id = 'neighbor'`,
		`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk) VALUES ('neighbor', 'neast', 'half', 0, 2, 1, $1, '')`,
	} {
		if _, err := w.pool.Exec(t.Context(), sql, now); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	before, counts := w.all(t, neighbor)
	for _, table := range []string{
		"arp_coverage", "arp_sweeps", "address_askers", "address_disputes", "address_links", "address_signs", "bindings", "collection_coverage", "collection_gaps", "collection_run_counts", "collection_runs", "device_days", "eye_answers",
		"device_older_days", "devices", "dhcp_askers", "dhcp_gateways", "dhcp_given", "dhcp_servers", "eye_charges", "eye_neighbors", "eye_pauses", "eye_usage", "eye_watches", "forwarding_polls", "forwarding_runs",
		"infrastructure_neighbors", "infrastructure_watches", "locations", "overheard", "passive_records", "passive_services", "port_changes", "port_states", "range_days", "responders",
		"router_answers", "router_days", "router_listings", "router_polls", "snapshot_chunks", "virtual_gateways", "watch_posts",
	} {
		if counts[table] == 0 {
			t.Errorf("the other organization has nothing in %s, so this shows nothing about it", table)
		}
	}
	for _, later := range []time.Duration{time.Hour, 26 * time.Hour, 40 * 24 * time.Hour, 400 * 24 * time.Hour, 4000 * 24 * time.Hour} {
		now = now.Add(later)
		for _, step := range steps {
			if err := step(t.Context(), "acme", now); err != nil {
				t.Fatal(err)
			}
		}
	}
	after, _ := w.all(t, neighbor)
	sameFacts(t, "what the other organization has after tidying up here", before, after)
}

// Which switch a host is plugged into has to do with what else is known of its MAC address, and that's a matter of
// each organization. Here, both have the same host in the same place, and it goes away in one of them.
func TestIntegrationHostsAtTwoOrganizations(t *testing.T) {
	t.Parallel()
	d := dbtest.NewBeside(t, dbtest.OwnIDs)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	d.MoveOut(t)
	envs := append([]*envelopev1.Envelope{w.sweep(w.at(-30), pc+" 192.0.2.50")}, n.read(t, w, w.at(0), "core-1", "access-1")...)
	for _, env := range envs {
		w.deliverTo(t, i, neighbor, theirs(env))
		w.one(t, i, env)
	}
	const where, ended = `SELECT count(*) AS a FROM locations WHERE mac = '` + pc + `'`, `SELECT end_reason AS a FROM location_history WHERE mac = '` + pc + `'`
	review := func() {
		t.Helper()
		if err := i.reviewSwitches(t.Context(), "acme", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	status := func(org, status string) {
		t.Helper()
		if _, err := w.pool.Exec(t.Context(), `UPDATE devices SET status = $2 WHERE org_id = $1 AND device_id = (SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = $3::text::macaddr)`, org, status, pc); err != nil {
			t.Fatal(err)
		}
	}
	review()
	w.want(t, "both have it", where, "1")
	status(neighbor, "retired")
	review()
	w.want(t, "only the other one's is retired", where, "1")
	w.exec(t, `DELETE FROM locations WHERE mac = $1::text::macaddr`, pc)
	review()
	w.want(t, "ours had got lost, and the other one's hadn't", where, "1")
	w.want(t, "so far, none has ended", ended)
	status(neighbor, "active")
	status("acme", "retired")
	review()
	w.want(t, "ours is hidden, but the switch still has it", ended)
	w.exec(t, `UPDATE forwarding_runs SET last_at = first_at WHERE mac = $1::text::macaddr`, pc)
	w.exec(t, `UPDATE locations SET current = false WHERE mac = $1::text::macaddr`, pc)
	review()
	w.want(t, "only ours is retired", ended, "retired")
}

// another adds an organization "other", in which these MAC addresses are a device's of a kind.
func (w *world) another(t *testing.T, kind string, macs ...string) {
	t.Helper()
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('other', 'theirs', 1, $1, 'active', $2, false, $2, $2, $2)`, kind, w.at(-60))
	for _, mac := range macs {
		w.exec(t, `INSERT INTO device_macs (org_id, device_id, mac, vendor) VALUES ('other', 'theirs', $1::text::macaddr, '')`, mac)
	}
}

// A host that answers at an address which a switch lists takes it from the switch, also if it's a switch itself for
// somebody else.
func TestIntegrationSomebodyElsesSwitchIsAHostHere(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	w.another(t, "infrastructure", printer)
	n.registerAt(t, w, w.at(-10), "core-1")
	n.boxes["core-1"].claims = [][2]string{{"02:00:5e:01:00:64", printerAt}}
	w.one(t, i, w.sweep(w.at(0), pc+" "+pcAt))
	w.one(t, i, n.read(t, w, w.at(5), "core-1")...)
	const switches = `SELECT host(ip) AS a FROM addresses WHERE org_id = 'acme' AND router_device_id IS NOT NULL ORDER BY 1`
	w.want(t, "what the switch lists", switches, "192.0.2.1", printerAt)
	for _, m := range []float64{30, 60} {
		clock = w.at(m + 2)
		w.one(t, i, w.sweep(w.at(m), printer+" "+printerAt))
	}
	w.want(t, "once a host answers there", switches, "192.0.2.1")
}

// How many hosts are on a port decides where one is that several switches have. An address that's an interface of
// somebody else's switch is a host here.
func TestIntegrationHostsOnAPortNextToAnother(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	w.another(t, "infrastructure", pc2, pc3)
	for _, sql := range []string{
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('other', 'their-lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('other', 'their-hq', 'HQ', 'their-lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('other', 'their-core', 'Core', '192.0.2.1', 'their-hq', 'their-lan', 'theirs')`,
		`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac)
			VALUES ('other', 'their-core', '1', 1, 6, true, '` + pc2 + `'), ('other', 'their-core', '2', 2, 6, true, '` + pc3 + `')`,
	} {
		w.exec(t, sql)
	}
	n.register(t, w, "core-1", "access-1")
	n.plug(pc2, "access-1", 1, 30)
	n.plug(pc3, "access-1", 1, 30)
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		network, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		s := newSwitches(tx, "acme", network, i.engine, newEvidence("acme", time.Now(), network, &i.cfg, nil))
		if err := s.rewire(ctx); err != nil {
			return err
		}
		port := topology.Place{Device: "access-1", Port: "0/1"}
		v := view{Wiring: s.wiring, hosts: map[topology.Place]int{}, asked: map[topology.Place]bool{port: true}}
		if err := s.countHosts(ctx, v); err != nil {
			return err
		}
		if v.hosts[port] != 3 {
			t.Errorf("there are %d hosts on the port, want 3", v.hosts[port])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// Whether an interface that a switch lists is plugged in somewhere else depends on who has its MAC address here.
func TestIntegrationSomebodyElsesHostHasItsMAC(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	w.another(t, "mac", pc3)
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "access-1", "core-1")...)
	// Nobody here has this one, so the switch may well be right about it.
	w.exec(t, `UPDATE infrastructure_interfaces SET mac = $1::text::macaddr WHERE infrastructure_device_id = 'core-1' AND name = '0/6'`, pc3)
	w.want(t, "whether it's somebody else's", `SELECT i.name AS a FROM infrastructure_interfaces i WHERE i.org_id = 'acme' AND i.mac = '`+pc3+`' AND `+notItsOwn)
	// The PC is a host here as well, and no switch of ours has it. One of theirs does.
	w.one(t, i, w.sweep(w.at(2), pc+" "+pcAt))
	w.exec(t, `DELETE FROM forwarding_runs WHERE mac = $1::text::macaddr`, pc)
	w.exec(t, `DELETE FROM locations WHERE mac = $1::text::macaddr`, pc)
	w.exec(t, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		VALUES ('other', $1::text::macaddr, 30, 'their-core', 'theirs', '0/5', $2, $2, true)`, pc, w.at(0))
	// The other one was a host on one of the switch's own ports.
	w.exec(t, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		SELECT 'acme', $1::text::macaddr, 30, 'core-1', device_id, '0/5', $2, $2, true FROM infrastructure_devices WHERE infrastructure_device_id = 'core-1'`, pc3, w.at(0))
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		network, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		s := newSwitches(tx, "acme", network, i.engine, newEvidence("acme", w.at(5), network, &i.cfg, nil))
		at := slices.IndexFunc(network.devices, func(d deviceRow) bool { return d.ID == "core-1" })
		list, err := s.elsewhere(ctx, &polled{deviceRow: network.devices[at], macs: []identity.MAC{identity.MustParseMAC(pc3), identity.MustParseMAC(pc)}}, nil)
		if err != nil || len(list) != 0 {
			t.Errorf("these are plugged in somewhere else: %v, %v", list, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// When a switch says that a host's address is its own, people are told where that host is plugged in, if one of our
// switches has it. And whether anybody looks where a host was goes by our eyes and switches.
func TestIntegrationSomebodyElsesSwitchHasTheHost(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	delete(n.hosts, pc)
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	w.another(t, "mac", pc)
	w.exec(t, `INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current)
		VALUES ('other', $1::text::macaddr, 30, 'their-core', 'theirs', '0/5', $2, $2, true)`, pc, w.at(0))
	n.registerAt(t, w, w.at(-5000), "core-1", "access-1")
	read := func(minute float64) {
		clock = w.at(minute + 1)
		w.one(t, i, n.read(t, w, w.at(minute), "access-1", "core-1")...)
	}
	clock = w.at(2)
	w.one(t, i, w.sweep(w.at(0), pc+" "+pcAt, n.boxes["core-1"].mac(0)+" 192.0.2.1"))
	read(5)
	read(200)
	n.boxes["core-1"].claims = [][2]string{{pc, ""}}
	read(400)
	read(415)
	w.want(t, "what people are told", `SELECT count(*) AS a FROM events WHERE type = 'switch.claims_host'`, "1")
	if claim := w.lastEvent(t, "switch.claims_host").GetSwitchClaimsHost(); claim.GetPluggedIn() != nil {
		t.Errorf("no switch of ours has it, and they're told that it's on %v", claim.GetPluggedIn())
	}
}

// Once nobody here looks where a host was, it's gone. Somebody else's switch, which hears of hosts anywhere, is no
// reason to wait for it.
func TestIntegrationOnlySomebodyElseStillLooks(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('other', 'their-lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('other', 'their-hq', 'HQ', 'their-lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('other', 'their-eye', 'their-hq', 'East', 'their-lan')`,
		`INSERT INTO watch_posts (org_id, post_id, reporter, eye_id) VALUES ('other', 'p1', 'their-core', 'their-eye')`,
	} {
		w.exec(t, sql)
	}
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.deliver(t, i, w.chatter(0, 10)...)
	w.quiet(t, i, 30)
	w.revoke(t, "east", 700)
	w.quiet(t, i, 700, 755, 765)
	w.want(t, "hosts that only the eye that was shut out could see", bindingsNow, "192.0.2.1 unwatched", "192.0.2.10 unwatched")
}

// How many new devices an interface may bring goes by who's new here. Somebody else may know them all.
func TestIntegrationSomebodyElseKnowsTheNewcomers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/28' WHERE range_id = 'office'`) // 16 addresses
	now := w.at(60)
	i := w.ingest(t, Config{NewDevices: 10, NewDevicesPerHour: 6, Now: func() time.Time { return now }})
	var macs []string
	var envs []*envelopev1.Envelope
	for n := range 40 {
		macs = append(macs, someMAC(n+1))
		envs = append(envs, w.arp(now.Add(time.Duration(n)*time.Millisecond), someMAC(n+1), "192.0.2.3"))
	}
	w.another(t, "mac", macs...)
	w.deliver(t, i, envs...)
	w.want(t, "how many there was no room for", `SELECT refused > 0 AS a FROM newcomer_budgets WHERE target = 'vlan30'`, "true")
}
