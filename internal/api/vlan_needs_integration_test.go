//go:build integration

package api

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// needsOf asks who needs some devices without a VLAN that has 10.20.0.0/16. Those that begin with "both" keep another network.
func needsOf(ctx context.Context, t *testing.T, pool *pgxpool.Pool, ids ...string) (*vlanNeeds, int) {
	t.Helper()
	queries := 0
	cfg := pool.Config().ConnConfig.Copy()
	cfg.Tracer = countsQueries{&queries}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	queries = 0
	lost := map[string]lostAt{}
	for _, id := range ids {
		lost[id] = lostAt{all: !strings.HasPrefix(id, "both")}
	}
	got, err := whoNeeds(ctx, conn, "acme", lost, []spaceNet{{"lan", netip.MustParsePrefix("10.20.0.0/16")}}, func(ip netip.Addr) bool { return ip.String() == "203.0.113.7" }, noon)
	if err != nil {
		t.Fatal(err)
	}
	return got, queries
}

func TestIntegrationWhoNeedsTheDevicesOfAVLAN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	// Each has an address, and some have a type or a system that somebody has said.
	for _, d := range []struct{ id, ip, kind string }{
		{"dhcp", "10.20.0.12", computer}, {"nps", "10.20.0.14", computer}, {"dc", "10.20.0.10", computer}, {"both-files", "10.20.0.31", computer}, {"pc", "10.20.0.70", computer}, {"door", "10.20.0.90", "security-misc"}, {"far", "10.60.0.13", computer},
	} {
		f.at(d.id, d.ip)
		f.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, $2, 'acme-admin', $3)`, d.id, d.kind, noon)
	}
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval) VALUES ('acme', 'kept', 'lan', '10.99.0.31', '02:00:5e:00:54:1f', 'both-files', 1, $1, $1, $1, '15 minutes')`, noon)
	f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, version, confidence, probably, clue, rule, reasons) VALUES ('acme', 'pc', 'os', 'windows', '11 24H2', 1, false, '', '', '[]'), ('acme', 'both-files', 'os', 'windows', 'Server 2025', 1, false, '', '', '[]')`)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'door', 'Critical')`)
	for _, s := range []struct {
		id, ip   string
		port     int
		protocol string
	}{{"pc", "10.20.0.70", 445, "smb"}, {"both-files", "10.20.0.31", 445, "smb"}, {"both-files", "10.99.0.31", 443, "http"}, {"door", "10.20.0.90", 443, "http"}} {
		f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen) VALUES ('acme', 'lan', $1, 'tcp', $2, 1, $3, $4, '', 'w1', $5, $5, $5)`, s.ip, s.port, s.id, s.protocol, noon)
	}
	// A directory has one of them among its domain controllers.
	f.exec(`INSERT INTO directory_computer_sources (org_id, source_id, name, config, secret, enabled) VALUES ('acme', 'ad', 'Office AD', '{}', '\x00', true)`)
	f.exec(`INSERT INTO directory_computers (org_id, source_id, object_id, dn, first_read_at, last_read_at) VALUES ('acme', 'ad', 'guid', 'CN=DC,OU=Domain Controllers,DC=example,DC=test', $1, $1)`, noon)
	f.exec(`INSERT INTO directory_computer_places (org_id, object_id, mac, first_at, last_at) SELECT 'acme', 'guid', mac, $1, $1 FROM device_macs WHERE device_id = 'dc'`, noon)

	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from, sent_from_since) VALUES
		('acme', 'one', 'dhcp', 'lan', 'a', $1, '10.20.0.12', $1), ('acme', 'two', 'far', 'lan', 'b', $1, '10.60.0.13', $1), ('acme', 'hidden', 'dhcp-02', 'lan', 'c', $1, '203.0.113.7', $1), ('acme', 'revoked', 'old', 'lan', NULL, $1, '10.60.0.99', $1)`, noon)
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dhcp', 'dhcp', 'dhcp', $1, $1), ('acme', 'nps', 'dhcp', 'nps.example.test', $1, $1)`, noon)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, read_at, dns, gateways, some_differ, given_at)
		SELECT 'acme', s, n::cidr, host(network(n::cidr) + 10)::inet, host(network(n::cidr) + 200)::inet, active, false, used, 0, 0, $1, '{10.20.0.10}', '{}', false, $1 FROM (VALUES
			('one', '10.30.0.0/24', true, 412), ('one', '10.40.0.0/24', true, 388), ('one', '10.50.0.0/24', false, 0), ('one', '10.20.0.0/24', true, 9), ('two', '10.40.0.0/24', true, 12), ('revoked', '10.30.0.0/24', true, 1)) x (s, n, active, used)`, noon)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash, heard, sent_from, sent_from_since) VALUES ('acme', 'nps', 'nps', 'd', $1, '10.20.0.14', $1)`, noon)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) SELECT 'acme', 'nps', m::macaddr, kind, who, who, $1, $1::timestamptz - make_interval(days => ago), true, '{}' FROM (VALUES
		('02:00:5e:00:60:01', 'person', 'alma', 1), ('02:00:5e:00:60:01', 'computer', 'pc-1', 1), ('02:00:5e:00:60:02', 'person', 'alma', 6), ('02:00:5e:00:60:03', 'person', 'lee', 8), ('02:00:5e:00:60:04', 'hint', '', 1)) x (m, kind, who, ago)`, noon)
	// An eye hears a server that sends nothing itself, in a network of somebody else.
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'far', 'hq', 'lan', 'east', 'attached', '10.70.0.0/24', 'eth0')`)
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface, learning, learned_at) VALUES ('acme', 'east', 'eth0', false, $1)`, noon)
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', '10.20.0.10', true, $1, $1), ('acme', 'east', 'eth0', '10.20.0.70', false, $1, $1)`, noon)

	got, _ := needsOf(t.Context(), t, f.pool, "dhcp", "nps", "dc", "both-files", "pc", "door")
	var all []string
	for _, d := range got.first {
		all = append(all, d.String())
	}
	want := []string{
		"door (critical): ",
		"dc: DHCP, DNS, directory; heard 1 10.70.0.0/24=0; dns 2 only 10.30.0.0/24=0 10.40.0.0/24=0",
		"dhcp: DHCP; scopes 1 only 10.30.0.0/24=412; scopes 1 one of two 10.40.0.0/24=388",
		"nps: sign-in; sign-ins 2",
		"both-files: files",
	}
	if !slices.Equal(all, want) {
		t.Errorf("got\n  %s\nwant\n  %s", strings.Join(all, "\n  "), strings.Join(want, "\n  "))
	}
	if !got.othersUnknown || !slices.Equal(got.withoutPlace, []string{"dhcp-02"}) {
		t.Error(got.othersUnknown, got.withoutPlace)
	}
	if none, _ := needsOf(t.Context(), t, f.pool); len(none.first) > 0 || none.othersUnknown {
		t.Error(none)
	}
}

// manyDevices makes a VLAN with so many devices, a tenth of them with services, and beside it a place with 60,000 people and computers that sign in, 400
// networks with DHCP, and 20,000 other devices.
func manyDevices(f *fixture, devices, others, networks, signIns int) (ids []string) {
	f.networks()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || n, 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, $2::integer) n`, noon, devices+others)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('02005e' || lpad(to_hex(n), 6, '0'))::macaddr, 'd' || n FROM generate_series(1, $1::integer) n`, devices+others)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		SELECT 'acme', 'b' || n, 'lan', CASE WHEN n <= $2 THEN '10.20.0.0'::inet ELSE '10.100.0.0'::inet END + n, ('02005e' || lpad(to_hex(n), 6, '0'))::macaddr, 'd' || n, 1, $1, $1, $1, '15 minutes' FROM generate_series(1, $3::integer) n`, noon.Add(-time.Hour), devices, devices+others)
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) SELECT 'acme', 'd' || n, 'general purpose', 1, 'r', '[]', 1, $1 FROM generate_series(1, $2::integer) n`, noon, devices+others)
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, service, worker_id, first_seen, since, last_seen)
		SELECT 'acme', 'lan', b.ip, 'tcp', p, 1, b.device_id, 'http', '', 'w1', $1, $1, $1 FROM bindings b, generate_series(8000, 8009) p WHERE substr(b.device_id, 2)::integer % 10 = 0`, noon)
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from, sent_from_since) VALUES ('acme', 'one', 'one', 'lan', 'a', $1, '10.20.0.1', $1), ('acme', 'two', 'two', 'lan', 'b', $1, '10.20.0.2', $1)`, noon)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, read_at, dns, gateways, some_differ, given_at)
		SELECT 'acme', s, set_masklen('10.128.0.0'::inet + n * 256, 24)::cidr, '10.128.0.0'::inet + n * 256 + 10, '10.128.0.0'::inet + n * 256 + 200, true, true, n, 9, 0, $1, '{10.20.0.1,10.20.0.2}', '{}', false, $1
		FROM generate_series(1, $2::integer) n, unnest('{one,two}'::text[]) s`, noon, networks)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash, heard, sent_from, sent_from_since) VALUES ('acme', 'nps', 'nps', 'd', $1, '10.20.0.3', $1)`, noon)
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		SELECT 'acme', 'nps', ('02005e' || lpad(to_hex(1 + n % $3), 6, '0'))::macaddr, 'person', 'p' || n, 'p' || n, $1, $1, true, '{}' FROM generate_series(1, $2::integer) n`, noon, signIns, devices+others)
	f.exec(`ANALYZE`)
	for n := range devices {
		ids = append(ids, fmt.Sprint("d", n+1))
	}
	return ids
}

// With five times as many devices, networks and sign-ins, it takes as many queries.
func TestIntegrationWhoNeedsThemStaysBatched(t *testing.T) {
	t.Parallel()
	ask := func(times int) int {
		f := newFixture(t)
		got, queries := needsOf(t.Context(), t, f.pool, manyDevices(f, 20*times, 20*times, 10*times, 40*times)...)
		if len(got.first) < 3 || got.first[0].needs[0].number != 10*times || got.first[0].needs[0].shared != bothLost {
			t.Errorf("%d times: %v", times, got.first)
		}
		return queries
	}
	few, many := ask(1), ask(5)
	if few != many || few > 16 {
		t.Errorf("%d queries, and with five times as much, it's %d", few, many)
	}
}

// TestIntegrationWhoNeedsManyDevices measures it for a VLAN with 2,000 devices at a place with 22,000. The trains leave it out:
//
//	PANOPTES_MEASURE=1 go test -tags integration -run '^TestIntegrationWhoNeedsManyDevices$' -v ./internal/api
func TestIntegrationWhoNeedsManyDevices(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("PANOPTES_MEASURE isn't set")
	}
	f := newFixtureOn(t, dbtest.New(t).App)
	ids := manyDevices(f, 2000, 20000, 400, 60000)
	cfg := f.pool.Config().ConnConfig.Copy()
	var timed timesQueries
	cfg.Tracer = &timed
	conn, err := pgx.ConnectConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.WithoutCancel(t.Context())) }()
	lost := map[string]lostAt{}
	for _, id := range ids {
		lost[id] = lostAt{all: true}
	}
	for range 5 {
		timed = timesQueries{}
		start := time.Now()
		got, err := whoNeeds(t.Context(), conn, "acme", lost, []spaceNet{{"lan", netip.MustParsePrefix("10.20.0.0/16")}}, func(netip.Addr) bool { return false }, noon)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%v for %d devices, and %d of them are something to others:\n%s", time.Since(start).Round(time.Millisecond), len(ids), len(got.first), strings.Join(timed.said, "\n"))
	}
}

// timesQueries notes how long each query takes, until its last row is read.
type timesQueries struct {
	said  []string
	began time.Time
	sql   string
}

func (q *timesQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	q.began, q.sql = time.Now(), strings.Join(strings.Fields(d.SQL), " ")
	return ctx
}

func (q *timesQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
	q.said = append(q.said, fmt.Sprintf("%6v  %.90s", time.Since(q.began).Round(time.Millisecond), q.sql))
}
