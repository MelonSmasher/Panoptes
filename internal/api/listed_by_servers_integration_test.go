//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// wellKnown adds a range with 192.0.2.0/28 in which everything is known but what DHCP gives out. .1 is the router's and .2 the eye's, .6 had
// somebody lately, and .0 and .15 are the network's.
func (f *fixture) wellKnown(id string) {
	f.t.Helper()
	day := func(ago int) string { return daysAgo(float64(ago)).UTC().Format(dayLayout) }
	f.ranged("acme", id, "lan", "192.0.2.0/28", "eth0")
	f.exec(`INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'east', 'eth0', '192.0.2.2', 28, true, false, $1)`, noon)
	f.exec(`INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'eth0', '192.0.2.1', '00:00:5e:00:53:01', $1)`, noon)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', 'core', 'core', '192.0.2.1', 'hq', 'lan', 'east')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'core', 'lan', '192.0.2.1', 1, 28), ('acme', 'core', 'lan', '198.51.100.1', 2, 24)`)
	f.exec(`INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ('acme', 'core', $1)`, daysAgo(300))
	f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
		SELECT 'acme', 'lan', '192.0.2.0/28', 'east', 'arp_sweep', $1::text::date - n, 16777215, 16777215, 4, '{hq/eth0}', '{1,2,3,4}' FROM generate_series(0, 40) n`, day(0))
	f.exec(`INSERT INTO router_days (org_id, infrastructure_device_id, context, day, hours, named, told) SELECT 'acme', 'core', '', $1::text::date - n, 16777215, 16777215, 16777215 FROM generate_series(0, 40) n`, day(0))
	f.exec(`INSERT INTO address_signs (org_id, address_space_id, ip, seen_on) VALUES ('acme', 'lan', '192.0.2.6', $1::text::date)`, day(29))
}

// Nobody has to type in what the servers say themselves. Each rule has a line that turns red without it.
func TestIntegrationDHCPServersSayWhatTheyGiveOut(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.wellKnown("servers")
	now := f.clock.now()
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from) VALUES ('acme', 'one', 'DHCP 1', 'lan', 'k1', $1, '198.51.100.7'), ('acme', 'two', 'DHCP 2', 'lan', 'k2', $1, NULL),
		('acme', 'far', 'DHCP far', 'lab', 'k3', $1, NULL), ('acme', 'gone', 'DHCP gone', 'lan', NULL, $1, NULL)`, now)
	f.exec(`UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'gone'`, now)
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at) VALUES ('other', 'one', 'DHCP other', 'lan', 'k4', $1)`, now)
	// scope is what a server says of the network, from one address to another. more changes that.
	scope := func(server string, from, to int, more string) {
		t.Helper()
		f.exec(fmt.Sprintf(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, kept, read_at, complete_at)
			VALUES ('acme', '%s', '192.0.2.0/28', '192.0.2.%d', '192.0.2.%d', true, false, 0, 1, 0, '{}', $1, $1)`, server, from, to), now)
		if more != "" {
			f.exec(`UPDATE dhcp_scopes SET ` + more + ` WHERE server_id = '` + server + `'`)
			f.exec(`UPDATE dhcp_scopes SET complete_at = read_at WHERE complete_at IS NULL AND kept IS NOT NULL AND server_id = $1`, server)
		}
	}
	kim, viewer := f.as("acme-member").addresses(), f.as("acme-viewer").addresses()
	// want is which addresses look free, what's missing for the others, and which addresses DHCP gives out, by whose list and who else does.
	want := func(what, want string) {
		t.Helper()
		resp := call(t, viewer.ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: "servers"})
		var free, dhcp, as, got []string
		for _, a := range resp.GetStretches() {
			text := strings.ReplaceAll(a.GetFirst()+"-"+a.GetLast(), "192.0.2.", ".")
			if a.GetLooksFree() {
				free = append(free, text)
			}
			if a.GetState() == apiv1.AddressStretch_STATE_DHCP {
				dhcp = append(dhcp, text)
			}
			if d := a.GetDoubt(); d == apiv1.AddressStretch_DOUBT_GATEWAY || d == apiv1.AddressStretch_DOUBT_DNS_SERVER {
				as = append(as, text+" "+strings.ToLower(strings.TrimPrefix(d.String(), "DOUBT_")))
			}
		}
		got = append(got, "free "+strings.Join(free, " "))
		for _, l := range resp.GetLacks() {
			got = append(got, strings.ToLower(strings.TrimPrefix(l.String(), "LACK_")))
		}
		got = append(got, "given "+strings.Join(dhcp, " "))
		if l := resp.GetDhcpListed(); l != nil {
			var spans, names []string
			for _, s := range l.GetSpans() {
				spans = append(spans, strings.ReplaceAll(s.GetFirst()+"-"+s.GetLast(), "192.0.2.", "."))
			}
			for _, s := range l.GetServers() {
				names = append(names, s.GetName())
			}
			got = append(got, fmt.Sprintf("listed %s by %s and %s", strings.Join(spans, " "), strings.Join(names, "+"), strings.Join(l.GetOthers(), "+")))
		}
		got = append(got, as...)
		if text := strings.Join(got, "; "); text != want {
			t.Errorf("%s:\n  %s\nwant\n  %s", what, text, want)
		}
	}
	over := func() { t.Helper(); f.exec(`DELETE FROM dhcp_scopes`); f.exec(`DELETE FROM dhcp_servers`) }

	want("nobody says anything", "free ; dhcp_unknown; given ")
	const good = "free .3-.5 .7-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 1 and "
	scope("one", 12, 13, "")
	want("a server's list", good)

	// The file and reserving go by the same.
	file := func(lines ...string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/export/addresses?range_id=servers", nil)
		if err != nil {
			t.Fatal(err)
		}
		file, err := f.as("acme-viewer").Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(file.Body)
		if closing := file.Body.Close(); err != nil || closing != nil || file.StatusCode != http.StatusOK {
			t.Fatal(file.Status, err, closing)
		}
		for _, line := range lines {
			if _, rest, ok := strings.Cut(string(raw), "\n"+line); !ok || strings.Contains(strings.SplitN(rest, "\n", 2)[0], ",true,") != strings.Contains(line, "silent") {
				t.Errorf("the file has no %q, or says something else of it", line)
			}
		}
	}
	file("192.0.2.12,dhcp,", "192.0.2.3,silent,")

	// What the servers give to devices as their gateway or DNS server is somebody's, whether it answers or not, whichever network they give it
	// to, and whoever has said what DHCP gives out here.
	f.exec(`UPDATE dhcp_scopes SET dns = '{192.0.2.3,203.0.113.53}', gateways = '{198.51.100.1}', some_differ = false, given_at = $1`, now)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, kept, read_at, complete_at, dns, gateways, some_differ, given_at)
		VALUES ('acme', 'two', '10.7.0.0/24', '10.7.0.10', '10.7.0.20', true, false, 0, 1, 0, '{}', $1, $1, '{192.0.2.14,192.0.2.9,192.0.2.1}', '{192.0.2.14}', false, $1)`, now)
	const given = "; .3-.3 dns_server; .9-.9 dns_server; .14-.14 gateway"
	want("what they give to devices", "free .4-.5 .7-.8 .10-.11; given .12-.13; listed .12-.13 by DHCP 1 and "+given)
	file("192.0.2.3,unsure,,dns_server,", "192.0.2.14,unsure,,gateway,", "192.0.2.4,silent,")
	for _, ip := range []string{"192.0.2.3", "192.0.2.14"} {
		if _, err := kim.ReserveAddresses(t.Context(), connect.NewRequest(&apiv1.ReserveAddressesRequest{RangeId: "servers", First: ip, Purpose: "x"})); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "by DHCP") {
			t.Errorf("reserving %s: %v", ip, err)
		}
	}
	call(t, kim.SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "servers"})
	want("somebody says that there's no DHCP", "free .4-.5 .7-.8 .10-.13; given "+given)
	f.exec(`DELETE FROM dhcp_parts`)
	f.exec(`UPDATE dhcp_scopes SET given_at = given_at - interval '8 days'`)
	want("they said so last week", good)
	f.exec(`DELETE FROM dhcp_scopes WHERE server_id = 'two'`)

	// An eye can hear of one that only some devices are given, and then the server's own list doesn't have it. It adds to the list.
	f.exec(`UPDATE dhcp_scopes SET dns = '{192.0.2.3}', gateways = '{}', some_differ = true, given_at = $1`, now)
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface, learning, learned_at) VALUES ('acme', 'east', 'eth0', false, $1)`, now)
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', '198.51.100.7', true, $1, $1)`, now)
	f.exec(`INSERT INTO dhcp_given (org_id, eye_id, interface, server, network, what, ip, given_on) VALUES ('acme', 'east', 'eth0', '198.51.100.7', '192.0.2.0/28', 'dns', '192.0.2.10', ($1::timestamptz AT TIME ZONE 'UTC')::date)`, now)
	want("an eye hears another DNS server", "free .4-.5 .7-.9 .11-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 1 and ; .3-.3 dns_server; .10-.10 dns_server")
	f.exec(`DELETE FROM dhcp_servers`)

	// A gateway that a list names is a router there. If nobody reads it, nobody can ask it whom it knows.
	f.exec(`UPDATE dhcp_scopes SET dns = '{}', gateways = '{192.0.2.1}'`)
	want("the gateway is a router that's read", good)
	f.exec(`UPDATE dhcp_scopes SET gateways = '{192.0.2.14}'`)
	want("the gateway is another router", "free ; nobody_says_reach; given .12-.13; listed .12-.13 by DHCP 1 and ; .14-.14 gateway")
	f.exec(`UPDATE dhcp_scopes SET dns = NULL, gateways = NULL, some_differ = NULL, given_at = NULL`)

	// Somebody's word wins for as long as it counts.
	call(t, kim.SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: "servers", Spans: []*apiv1.AddressSpan{{First: "192.0.2.7", Last: "192.0.2.8"}}})
	want("somebody says something else", "free .3-.5 .9-.14; given .7-.8")
	f.exec(`UPDATE dhcp_parts SET said_at = said_at - interval '366 days'`)
	want("that's too long ago", good)
	f.exec(`DELETE FROM dhcp_scopes`)
	want("that's too long ago, and there's no list", "free ; dhcp_outdated; given .7-.8")
	scope("one", 12, 13, `complete_at = read_at - interval '61 minutes'`)
	want("both are too old", "free ; dhcp_outdated; given ; listed  by  and DHCP 1")
	over()
	f.exec(`DELETE FROM dhcp_parts`)

	scope("one", 3, 13, `excluded_firsts = '{192.0.2.4,192.0.2.9}', excluded_lasts = '{192.0.2.8,192.0.2.11}'`)
	want("what it leaves out", "free .4-.5 .7-.11 .14-.14; given .3-.3 .12-.13; listed .3-.3 .12-.13 by DHCP 1 and ")
	f.exec(`UPDATE dhcp_scopes SET kept = '{192.0.2.10,192.0.2.14}', complete_at = complete_at - interval '1 minute'`)
	want("what it leaves out, and sets aside for somebody", "free .4-.5 .7-.9 .11-.11; given .3-.3 .10-.10 .12-.14; listed .3-.3 .10-.10 .12-.14 by DHCP 1 and ")
	over()

	scope("one", 12, 13, `complete_at = complete_at - interval '61 minutes'`)
	want("a list that's too old", "free ; dhcp_outdated; given ; listed  by  and DHCP 1")
	over()
	scope("one", 12, 13, "")
	f.exec(`UPDATE dhcp_scopes SET complete_at = NULL, read_at = read_at + interval '1 minute'`)
	want("a list of which only a part is there", "free ; dhcp_outdated; given ; listed  by  and DHCP 1")
	over()
	scope("one", 12, 13, `active = false`)
	want("it's switched off", "free ; dhcp_unknown; given ")
	scope("two", 12, 13, "")
	want("it's switched off, and another one has it", "free .3-.5 .7-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 2 and ")
	f.exec(`UPDATE dhcp_scopes SET complete_at = complete_at - interval '2 hours' WHERE server_id = 'one'`)
	want("it was switched off hours ago, and nobody has heard of it since", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 2 and DHCP 1")
	over()
	for _, server := range []string{"far", "gone"} {
		scope(server, 12, 13, "")
		want("the server "+server, "free ; dhcp_unknown; given ")
		over()
	}
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, kept, read_at, complete_at) VALUES ('other', 'one', '192.0.2.0/28', '192.0.2.12', '192.0.2.13', true, false, 0, 1, 0, '{}', $1, $1)`, now)
	want("another organization's", "free ; dhcp_unknown; given ")
	over()

	// Several servers for one network.
	scope("one", 12, 12, "")
	scope("two", 13, 13, "")
	want("each has a part", "free .3-.5 .7-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 1+DHCP 2 and ")
	over()
	scope("one", 12, 13, "paired = true")
	want("a partner that nobody knows", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and ")
	scope("two", 12, 13, "paired = true")
	want("both partners", "free .3-.5 .7-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 1+DHCP 2 and ")
	f.exec(`UPDATE dhcp_scopes SET complete_at = complete_at - interval '2 hours' WHERE server_id = 'two'`)
	want("a partner that has gone quiet", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and DHCP 2")
	over()

	// One that sends its leases, and doesn't say from which networks, as an older script does. Without a lease there, nobody knows of it.
	scope("one", 12, 13, "")
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) VALUES ('acme', 'two', '10.7.0.9', '00:00:5e:00:53:77', 'active', $1), ('acme', 'one', '192.0.2.12', '00:00:5e:00:53:77', 'active', $1)`, now)
	want("one that has leases elsewhere", good)
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) VALUES ('acme', 'two', '192.0.2.11', '00:00:5e:00:53:77', 'active', $1)`, now)
	want("one that has a lease there", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and DHCP 2")
	f.exec(`DELETE FROM dhcp_leases`)
	over()

	// Half of a network is on the page, and what's known of the other half counts as well.
	scope("one", 12, 13, "")
	f.exec(`UPDATE dhcp_scopes SET network = '192.0.2.0/24'`)
	want("a larger network", good)
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) VALUES ('acme', 'two', '192.0.2.200', '00:00:5e:00:53:77', 'active', $1)`, now)
	want("another one that has a lease in its other half", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and DHCP 2")
	f.exec(`DELETE FROM dhcp_leases`)
	f.ranged("acme", "half", "lan", "192.0.2.128/25", "eth9")
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'eth9')`)
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth9', '192.0.2.222', true, $1, $1)`, now)
	want("an eye hears another one in its other half", "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and 192.0.2.222")
	over()

	// One that an eye hears.
	hear := func(server string, ago time.Duration) {
		t.Helper()
		f.exec(`DELETE FROM dhcp_servers`)
		f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'eth0') ON CONFLICT DO NOTHING`)
		f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES ('acme', 'east', 'eth0', $1, true, $2, $2)`, server, now.Add(-ago))
	}
	scope("one", 12, 13, "")
	const other = "free ; dhcp_other; given .12-.13; listed .12-.13 by DHCP 1 and "
	hear("192.0.2.9", time.Hour)
	want("one that sends no list", other+"192.0.2.9")
	hear("192.0.2.9", 31*24*time.Hour)
	want("one that was there last month", good)
	hear("198.51.100.7", time.Hour)
	want("the server itself", good)
	f.device("acme", "late", "active")
	f.bind("acme", "late", "lan", "198.51.100.7", now.Add(time.Minute), "", now)
	want("somebody who has got the server's address since", other+"198.51.100.7")
	f.exec(`DELETE FROM bindings WHERE device_id = 'late'`)
	f.exec(`UPDATE lease_servers SET sent_from = '198.51.100.7' WHERE server_id = 'two'`)
	want("two servers send from there, and nobody knows which one it is", other+"198.51.100.7")
	f.exec(`UPDATE lease_servers SET sent_from = '198.51.100.8' WHERE server_id = 'two'`)
	hear("198.51.100.8", time.Hour)
	want("one that only sends the leases of other networks", other+"DHCP 2")
	// Whoever reserves an address reads all of that, too.
	kept := call(t, kim.ReserveAddresses, &apiv1.ReserveAddressesRequest{RangeId: "servers", First: "192.0.2.4", Purpose: "Rack 4"})
	call(t, kim.CancelReservation, &apiv1.CancelReservationRequest{ReservationId: kept.GetReservation().GetReservationId()})
	hear("192.0.2.9", time.Hour)
	f.device("acme", "dhcp-1", "active")
	f.bind("acme", "dhcp-1", "lan", "192.0.2.9", noon.Add(-48*time.Hour), "", noon)
	f.bind("acme", "dhcp-1", "lan", "198.51.100.7", noon.Add(-48*time.Hour), "", noon)
	want("the server itself, by another address of its device", "free .3-.5 .7-.8 .10-.11 .14-.14; given .12-.13; listed .12-.13 by DHCP 1 and ")
	over()

	// Without a word of anybody, reserving works as before.
	scope("one", 12, 13, "")
	made := call(t, kim.ReserveAddresses, &apiv1.ReserveAddressesRequest{RangeId: "servers", First: "192.0.2.12", Purpose: "Rack 4"})
	call(t, kim.CancelReservation, &apiv1.CancelReservationRequest{ReservationId: made.GetReservation().GetReservationId()})
	if _, err := kim.ReserveAddresses(t.Context(), connect.NewRequest(&apiv1.ReserveAddressesRequest{RangeId: "servers", First: "192.0.2.15", Purpose: "x"})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Error(err)
	}
}

// Count calls on the HTTP server without replacing the database lock checks.
type addressQueries struct {
	pgx.QueryTracer
	count atomic.Int64
}

func (q *addressQueries) TraceQueryStart(ctx context.Context, c *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	q.count.Add(1)
	return q.QueryTracer.TraceQueryStart(ctx, c, data)
}

// A place with 130 networks, each on two servers, which eyes have gone through every day for more than a year. Neither one of them nor a range
// with all of them takes long, also if it's somebody's word that counts there.
func TestIntegrationManyNetworksOfDHCPServers(t *testing.T) {
	t.Parallel()
	cfg := dbtest.New(t).App.Config()
	queries := &addressQueries{QueryTracer: cfg.ConnConfig.Tracer}
	cfg.ConnConfig.Tracer = queries
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f := newFixtureOn(t, pool)
	f.networks()
	f.viewer()
	now := f.clock.now()
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, heard_at, sent_from) SELECT 'acme', 's' || n, 'DHCP ' || n, 'lan', 'k' || n, $1, ('198.51.100.' || n)::inet FROM generate_series(1, 4) n`, now)
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, excluded_firsts, excluded_lasts, kept, read_at, complete_at)
		SELECT 'acme', 's' || (n % 2 * 2 + s), ('10.9.' || n || '.0/24')::cidr, ('10.9.' || n || '.20')::inet, ('10.9.' || n || '.250')::inet, true, true, 100, 131, 40,
			ARRAY[('10.9.' || n || '.30')::inet, ('10.9.' || n || '.60')::inet], ARRAY[('10.9.' || n || '.39')::inet, ('10.9.' || n || '.69')::inet], ARRAY(SELECT ('10.9.' || n || '.' || k)::inet FROM generate_series(5, 44) k), $1, $1
		FROM generate_series(0, 129) n, generate_series(1, 2) s`, now)
	// One server has set aside every other address of a network of its own size.
	f.exec(`INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, kept, read_at, complete_at)
		SELECT 'acme', 's1', '10.9.192.0/18', '10.9.192.1', '10.9.192.9', true, false, 1, 1, 8000, ARRAY(SELECT '10.9.192.0'::inet + 2 * k FROM generate_series(1, 8000) k), $1, $1`, now)
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, confirmed_at) SELECT 'acme', 's' || (n % 2 * 2 + 1), ('10.9.' || n || '.' || h)::inet, '00:00:5e:00:53:77', 'active', $1 FROM generate_series(0, 129) n, generate_series(20, 200) h`, now)
	f.ranged("acme", "one", "lan", "10.9.7.0/24", "eth7")
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'all', 'hq', 'lan', 'east', 'routed', '10.9.0.0/16', '10.9.0.1')`)
	f.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ('acme', 'east', 'eth7')`)
	f.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) SELECT 'acme', 'east', 'eth7', '198.51.100.' || n, true, $1, $1 FROM generate_series(1, 9) n`, now)
	f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, places, sample)
		SELECT 'acme', 'lan', ('10.9.' || n || '.0/24')::cidr, 'east', 'ip_sweep', ($1::timestamptz AT TIME ZONE 'UTC')::date - d, 16777215, 16777215, 4, '{hq}', '{1,2,3,4}' FROM generate_series(0, 129) n, generate_series(0, 390) d`, now)
	most := map[string]time.Duration{"one": time.Second, "all": 6 * time.Second}
	// Both requests have the same eyes and a single address space. Extra scopes and leases may add
	// rows, but reading the same block should take no extra queries in the larger range.
	var single int64
	ask := func(what, id, block string, dhcp uint32) *apiv1.DhcpListed {
		t.Helper()
		began := time.Now()
		viewer := f.as("acme-viewer").addresses()
		before := queries.count.Load()
		resp := call(t, viewer.ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: id, Block: block})
		took := time.Since(began)
		n := queries.count.Load() - before
		t.Logf("%s, %s: %s, %d queries", id, what, took.Round(time.Millisecond), n)
		if id == "one" {
			single = n
		} else if n > single || n == 0 {
			t.Errorf("%s: %d queries for one network, %d for the whole range", what, single, n)
		}

		if took > most[id] {
			t.Errorf("%s, %s took %s", id, what, took)
		}
		for _, b := range resp.GetBlocks() {
			if b.GetCidr() == block {
				if b.GetDhcp() != dhcp {
					t.Errorf("%s, %s: %s has %d addresses given out by DHCP, want %d", id, what, block, b.GetDhcp(), dhcp)
				}
				return resp.GetDhcpListed()
			}
		}
		t.Fatalf("%s, %s: missing block %s", id, what, block)
		return nil
	}
	for _, id := range []string{"one", "all"} {
		l := ask("by the lists", id, "10.9.7.0/24", 236)
		if len(l.GetServers()) != 2 || len(l.GetSpans()) != 2 || l.GetSpans()[0].GetFirst() != "10.9.7.5" || l.GetSpans()[1].GetLast() != "10.9.7.250" || len(l.GetOthers()) != 7 {
			t.Errorf("%s: %v", id, l)
		}
	}
	// Only what's in the block comes along.
	if l := ask("many that are set aside", "all", "10.9.200.0/24", 128); len(l.GetSpans()) != 128 || l.GetSpans()[0].GetFirst() != "10.9.200.0" {
		t.Errorf("%d parts", len(l.GetSpans()))
	}
	f.exec(`INSERT INTO dhcp_parts (org_id, address_space_id, cidr, firsts, lasts, said_by, said_at) SELECT 'acme', 'lan', cidr, ARRAY[set_masklen(cidr::inet + 100, 32)], ARRAY[set_masklen(cidr::inet + 199, 32)], (SELECT user_id FROM users WHERE org_id = 'acme' LIMIT 1), $1::timestamptz - interval '20 days' FROM ranges WHERE range_id IN ('one', 'all')`, now)
	// The manual interval starts 100 addresses into each range. Only the smaller range's interval falls in block 7.
	for _, id := range []string{"one", "all"} {
		if l := ask("by somebody's word", id, "10.9.7.0/24", map[string]uint32{"one": 100, "all": 0}[id]); l != nil {
			t.Errorf("%s: %v", id, l)
		}
	}
}

func TestIntegrationRangeHistorySources(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.ranged("acme", "one", "lan", "192.0.2.0/24", "eth0")
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme','west','hq','West','lan')`)
	// East is only attached. Its older routed history, and West's, belong in the history of silence alone.
	f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, skipped, places, sample)
		SELECT 'acme','lan','192.0.2.0/24',eye,method,($1::timestamptz AT TIME ZONE 'UTC')::date - ago, 15, 12, 2, ARRAY[('192.0.2.' || ago || '/32')::cidr], ARRAY[eye], ARRAY[ago]
		FROM (VALUES ('east', 'arp_sweep', 3), ('east', 'ip_sweep', 2), ('west', 'arp_sweep', 1), ('east', 'arp_sweep', 0)) x(eye,method,ago)`, noon)
	r, err := f.srv.readRange(t.Context(), "acme", "one")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.looks) != 4 || len(r.free.Eyes) != 1 || len(r.free.Eyes[0].Sweeps) != 2 {
		t.Fatalf("got %v and %v", r.looks, r.free.Eyes)
	}
	for ago, l := range r.looks {
		if l.on != dayOf(daysAgo(float64(ago))) || len(l.skipped) != 1 || l.skipped[0].String() != fmt.Sprintf("192.0.2.%d/32", ago) {
			t.Errorf("day %d: %v", ago, l)
		}
	}
	for i, s := range r.free.Eyes[0].Sweeps {
		if s.Hours != 12 || len(s.Sample) != 1 || int(s.Sample[0]) != 3*i || len(s.Places) != 1 || s.Places[0] != "east" {
			t.Errorf("wrong sweep %d: %v", i, s)
		}
	}
}

// Days that look alike can be delivered together. A different day between them and other observations
// on the same day must keep their own evidence and their place in both histories.
func TestIntegrationRangeHistoryDays(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.ranged("acme", "one", "lan", "192.0.2.0/24", "eth0")
	f.exec(`INSERT INTO range_days (org_id, address_space_id, cidr, eye_id, method, day, hours, named, answered, skipped, places, gateways, sample)
		SELECT 'acme', 'lan', net::cidr, 'east', method, ($1::timestamptz AT TIME ZONE 'UTC')::date - ago,
			hours, hours, others, ARRAY[('192.0.2.' || skip || '/32')::cidr], '{hq}', '{02:00:00:00:00:01}', sample
		FROM (VALUES
			('192.0.2.0/24', 'arp_sweep', 3, 15, 2, 8, ARRAY[1,2]),
			('192.0.2.0/24', 'arp_sweep', 1,  7, 3, 8, ARRAY[2,3]),
			('192.0.2.0/24', 'arp_sweep', 0, 15, 2, 8, ARRAY[1,2]),
			('192.0.2.0/24', 'ip_sweep',  0,  1, 1, 9, ARRAY[5]),
			('192.0.2.0/25', 'arp_sweep', 0,  3, 0,10, '{}'::int[]),
			('192.0.2.0/24', 'arp_sweep', 2,  1, 1, 8, ARRAY[4]),
			('192.0.2.0/24', 'arp_sweep', 4,  1, 0, 8, '{}'::int[]),
			('192.0.2.0/24', 'arp_sweep', 5, 15, 2, 8, ARRAY[1,2])
		) x(net, method, ago, hours, others, skip, sample)`, noon)
	f.exec(`UPDATE range_days SET places = '{branch}', gateways = '{02:00:00:00:00:02}', spoken_for = 4
		WHERE org_id = 'acme' AND day = ($1::timestamptz AT TIME ZONE 'UTC')::date - 5`, noon)
	r, err := f.srv.readRange(t.Context(), "acme", "one")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.looks) != 8 || len(r.free.Eyes) != 1 || len(r.free.Eyes[0].Sweeps) != 7 {
		t.Fatalf("got %v and %v", r.looks, r.free.Eyes)
	}
	for i, want := range []struct{ ago, skip int }{{0, 8}, {0, 9}, {0, 10}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}} {
		l := r.looks[i]
		if l.on != dayOf(daysAgo(float64(want.ago))) || len(l.skipped) != 1 || l.skipped[0].String() != fmt.Sprintf("192.0.2.%d/32", want.skip) {
			t.Errorf("history row %d: %v", i, l)
		}
	}
	for i, want := range []struct {
		ago    int
		bits   int
		hours  uint32
		others int
		sample []int32
	}{
		{0, 24, 15, 2, []int32{1, 2}},
		{0, 25, 3, 0, nil},
		{1, 24, 7, 3, []int32{2, 3}},
		{2, 24, 1, 1, []int32{4}},
		{3, 24, 15, 2, []int32{1, 2}},
		{4, 24, 1, 0, nil},
		{5, 24, 11, 2, []int32{1, 2}},
	} {
		s := r.free.Eyes[0].Sweeps[i]
		place, gateway := "hq", "02:00:00:00:00:01"
		if want.ago == 5 {
			place, gateway = "branch", "02:00:00:00:00:02"
		}
		if !slices.Equal(s.Places, []string{place}) || !slices.Equal(s.Gateways, []string{gateway}) {
			t.Errorf("day %d has the wrong network: %v, %v", want.ago, s.Places, s.Gateways)
		}
		if int(s.On) != int(dayOf(daysAgo(float64(want.ago)))) || s.Net.Bits() != want.bits || s.Hours != want.hours || s.Others != want.others || !slices.Equal(s.Sample, want.sample) {
			t.Errorf("sweep %d: %v, want %v", i, s, want)
		}
	}
	// A caller growing an older sample must not overwrite another day's evidence.
	sweeps := r.free.Eyes[0].Sweeps
	sweeps[4].Sample = append(sweeps[4].Sample, 99)
	if !slices.Equal(sweeps[2].Sample, []int32{2, 3}) {
		t.Errorf("growing the sample from three days ago changed yesterday's: %v", sweeps[2].Sample)
	}
}
