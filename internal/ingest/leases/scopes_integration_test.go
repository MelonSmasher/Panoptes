//go:build integration

package leases

import (
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

const (
	asNetworks = `SELECT network || ' ' || host(first_ip) || ' ' || host(last_ip) || ' ' || in_use || ' ' || free || ' ' || reserved || ' ' || array_to_string(servers, '+') FROM dhcp_networks ORDER BY network`
	asDays     = `SELECT network || ' ' || day || ' ' || in_use || ' ' || free FROM dhcp_scope_days ORDER BY network, day`
	asFull     = `SELECT network::text FROM dhcp_scopes_full ORDER BY network`
)

func gives(network string, inUse, free int, paired bool) Scope {
	reserved := 95
	p := network[:len(network)-len("0/24")]
	return Scope{Network: network, From: p + "10", To: p + "250", Active: true, Failover: paired, InUse: &inUse, Free: &free, Reserved: &reserved}
}

// scopes sends a list with those networks from one of the two servers.
func (w *world) scopes(server string, minute int, list ...Scope) {
	w.Helper()
	if list == nil {
		list = []Scope{}
	}
	p := Post{Form: 1, Snapshot: fmt.Sprint(server, minute), Part: 1, Parts: 1, SentAt: at(minute), Leases: []Lease{says("192.0.2.5", macA, "pc")}, Scopes: list}
	if err := Import(w.Context(), w.app, nps.Hash(map[string]string{"one": key, "two": key + "2"}[server]), p, at(minute)); err != nil {
		w.Fatal(err)
	}
}

// told are the events since the last time, as people get them.
func (w *world) told(want ...string) {
	w.Helper()
	rows, err := w.seen.Query(w.Context(), `WITH e AS (DELETE FROM events WHERE type LIKE 'dhcp.network%' RETURNING *), o AS (DELETE FROM outbox WHERE subject LIKE 'evt.acme.dhcp.network%' RETURNING 1)
		SELECT e.type, e.event, (SELECT count(*) FROM o) FROM e ORDER BY e.occurred_at, e.event_id`)
	if err != nil {
		w.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var typ string
		var raw []byte
		var sent int
		var ev eventsv1.Event
		if err := rows.Scan(&typ, &raw, &sent); err != nil {
			w.Fatal(err)
		} else if err := proto.Unmarshal(raw, &ev); err != nil {
			w.Fatal(err)
		} else if sent != len(want) {
			w.Errorf("%d events are on their way, want %d", sent, len(want))
		}
		n := ev.GetDhcpNetworkFull()
		if n == nil {
			n = ev.GetDhcpNetworkFreed()
		}
		got = append(got, fmt.Sprintf("%s %s %d %d %s %s baseline=%t", typ, n.GetNetwork(), n.GetInUse(), n.GetFree(), n.GetRangeId(), n.GetSiteId(), ev.GetBaseline()))
	}
	if rows.Err() != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		w.Errorf("told %q, want %q, %v", got, want, rows.Err())
	}
}

func pair(t *testing.T) *world {
	w := newWorld(t)
	w.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash) VALUES ('acme', 'two', 'DHCP 2', 'lan', $1)`, nps.Hash(key+"2"))
	return w
}

func TestIntegrationAPairIsOneNetwork(t *testing.T) {
	t.Parallel()
	w := pair(t)
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0')`)
	const net = "192.0.2.0/24"

	w.scopes("one", 0, gives(net, 219, 24, true))
	w.told("dhcp.network_full " + net + " 219 24 office hq baseline=true") // what a server starts out with is no news of today
	// Its partner counts the same a little differently, and that isn't news with every list.
	w.scopes("two", 1, gives(net, 218, 25, true))
	w.want("both", asNetworks, net+" 192.0.2.10 192.0.2.250 218 25 95 one+two")
	w.scopes("one", 15, gives(net, 219, 24, true))
	w.scopes("two", 16, gives(net, 210, 33, true)) // 86 %
	w.told()
	w.want("still full", asFull, net)
	w.scopes("one", 30, gives(net, 206, 37, true)) // 84 %
	w.told("dhcp.network_freed " + net + " 206 37 office hq baseline=false")
	w.scopes("two", 31, gives(net, 206, 37, true))
	w.told()
	w.scopes("two", 46, gives(net, 243, 0, true))
	w.scopes("one", 47, gives(net, 243, 0, true))
	w.told("dhcp.network_full " + net + " 243 0 office hq baseline=false")
	w.exec(`UPDATE dhcp_scopes_full SET since = since + interval '1 day'`) // the clock was ahead then, and has been set right since
	w.scopes("one", 60, gives(net, 10, 233, true))
	w.told("dhcp.network_freed " + net + " 10 233 office hq baseline=false")
	w.want("the most of the day", asDays, net+" "+at(0).UTC().Format("2006-01-02")+" 243 0")
}

func TestIntegrationHowFullNetworksAre(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const a, b, c = "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
	line := func(network string, inUse, free, reserved int, servers string) string {
		p := network[:len(network)-len("0/24")]
		return fmt.Sprintf("%s %s10 %s250 %d %d %d %s", network, p, p, inUse, free, reserved, servers)
	}
	// Two servers that split a network by hand each count their own part. One that's switched off doesn't count, however full it is.
	off := gives(c, 100, 0, false)
	off.Active = false
	w.scopes("one", 0, gives(a, 90, 10, false), gives(b, 5, 95, false), off)
	w.told("dhcp.network_full " + a + " 90 10   baseline=true")
	w.scopes("two", 1, gives(a, 0, 100, false))
	w.told("dhcp.network_freed " + a + " 90 110   baseline=false")
	w.want("the sum", asNetworks, line(a, 90, 110, 190, "one+two"), line(b, 5, 95, 95, "one"))

	// What a server can't say, or an older script doesn't, stays.
	silent := gives(a, 0, 0, false)
	silent.InUse, silent.Free, silent.Reserved = nil, nil, nil
	negative, outside, backwards := gives(b, -1, 5, false), gives(b, 1, 5, false), gives(b, 1, 5, false)
	outside.To, backwards.From = "203.0.113.9", "198.51.100.251"
	for i, odd := range []Scope{negative, outside, backwards} {
		w.scopes("one", 15+5*i, silent, odd, gives("203.0.113.1/24", 1, 1, false))
	}
	w.sent(40, says("192.0.2.5", macA, "pc"))
	w.want("nothing new", asNetworks, line(a, 90, 110, 190, "one+two"), line(b, 5, 95, 95, "one"))

	// The networks don't wait for the leases of the other parts.
	if err := w.post(50, Post{Snapshot: "long", Part: 1, Parts: 2, SentAt: at(50), Leases: []Lease{says("192.0.2.5", macA, "pc")}, Scopes: []Scope{gives(a, 50, 50, false), gives(b, 99, 1, false)}}); err != nil {
		t.Fatal(err)
	}
	w.told("dhcp.network_full " + b + " 99 1   baseline=false")
	// Nobody gives out addresses there any more. That's not room again.
	w.scopes("one", 55, gives(a, 50, 50, false))
	w.told()
	w.want("the other one is gone", asNetworks, line(a, 50, 150, 190, "one+two"))
	w.want("nobody waits for it", asFull)
	w.exec(`UPDATE lease_servers SET removed_at = $1 WHERE server_id = 'two'`, at(56))
	w.want("without the other server", asNetworks, line(a, 50, 50, 95, "one"))
	w.scopes("one", 70)
	w.want("none at all", asNetworks)
}
