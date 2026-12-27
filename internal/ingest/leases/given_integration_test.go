//go:build integration

package leases

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// giving adds what devices are given to a network.
func giving(s Scope, given string) Scope {
	s.Given = json.RawMessage(given)
	return s
}

func (w *world) given(what string, within string, minute int, want ...string) {
	w.Helper()
	var in netip.Prefix
	if within != "" {
		in = netip.MustParsePrefix(within)
	}
	list, err := ReadGiven(w.Context(), w.app, "acme", "lan", in, at(minute))
	if err != nil {
		w.Fatal(err)
	}
	got := make([]string, len(list))
	for i, g := range list {
		got[i] = fmt.Sprint(g.Network, " ", g.DNS, " ", g.Gateways, " ")
		for _, s := range g.Servers {
			got[i] += s.Name + "+"
		}
		got[i] = strings.TrimSuffix(got[i], "+") + strings.Trim(fmt.Sprint(g.From), "[]")
		if g.SomeDiffer {
			got[i] += " some differ"
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		w.Errorf("%s: got\n  %s\nwant\n  %s", what, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

func TestIntegrationWhatServersGive(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const a, b, c = "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"
	const day = 24 * 60
	full := gives(b, 5, 95, false)
	w.scopes("one", 0, gives(a, 5, 95, true), full)
	w.given("a script that doesn't say", "", 0)
	w.scopes("one", 15,
		giving(gives(a, 5, 95, true), `{"dns": ["192.0.2.53", "192.0.2.54"], "gateways": ["192.0.2.1"], "some_differ": false}`),
		giving(full, `{"dns": [], "gateways": ["198.51.100.1"], "some_differ": true}`))
	want := []string{a + " [192.0.2.53 192.0.2.54] [192.0.2.1] DHCP 1", b + " [] [198.51.100.1] DHCP 1 some differ"}
	w.given("what it says once", "", 15, want...)
	w.given("in one range", "198.51.100.128/25", 15, want[1])

	// The other lists of the day don't say it, and one that can't be read is the same as that. How full they are goes on.
	w.scopes("one", 30, gives(a, 6, 94, true), giving(full, `{"dns": "198.51.100.53", "gateways": []}`))
	w.want("how full it is since", `SELECT in_use::text FROM dhcp_scopes WHERE network = '`+a+`'`, "6")
	w.given("what it said before", "", 30, want...)

	// Its partner says the same in another order, and later something else.
	w.scopes("two", 31, giving(gives(a, 6, 94, true), `{"dns": ["192.0.2.54", "192.0.2.53"], "gateways": ["192.0.2.1"]}`))
	w.given("two that say the same", a, 31, a+" [192.0.2.53 192.0.2.54] [192.0.2.1] DHCP 1+DHCP 2")
	w.scopes("two", 46, giving(gives(a, 6, 94, true), `{"dns": ["192.0.2.54"], "gateways": ["192.0.2.1"]}`))
	w.given("two that differ", a, 46, a+" [192.0.2.53 192.0.2.54] [192.0.2.1] DHCP 1", a+" [192.0.2.54] [192.0.2.1] DHCP 2")

	// An address space of its own, a network that's switched off, and one that the server doesn't have any more.
	if list, err := ReadGiven(t.Context(), w.app, "acme", "elsewhere", netip.Prefix{}, at(46)); err != nil || len(list) != 0 {
		t.Error(list, err)
	}
	off := gives(b, 5, 95, false)
	off.Active = false
	w.scopes("one", 60, gives(a, 6, 94, true), off)
	w.given("a network that's switched off", b, 60)
	w.scopes("one", 75, gives(a, 6, 94, true), gives(c, 1, 9, false))
	w.scopes("one", 90, gives(a, 6, 94, true), gives(b, 5, 95, false))
	w.given("a network that was gone in between", b, 90)

	// What nobody has said for a week doesn't count any more.
	w.scopes("one", 6*day, gives(a, 6, 94, true))
	w.given("days later", a, 6*day, a+" [192.0.2.53 192.0.2.54] [192.0.2.1] DHCP 1", a+" [192.0.2.54] [192.0.2.1] DHCP 2")
	w.given("a week later", a, 7*day+20, a+" [192.0.2.54] [192.0.2.1] DHCP 2")
	w.exec(`UPDATE lease_servers SET removed_at = now(), key_hash = NULL WHERE server_id = 'two'`)
	w.given("a server that somebody has removed", a, 7*day+20)
}

// What eyes hear counts from servers that belong there, once that's known, and only where no server speaks for itself.
func TestIntegrationWhatEyesHeard(t *testing.T) {
	t.Parallel()
	w := pair(t)
	const a, b = "192.0.2.0/24", "198.51.100.0/24"
	w.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	w.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'lan', 'east', 'attached', '` + a + `', 'eth0'), ('acme', 'lab', 'hq', 'lan', 'east', 'attached', '` + b + `', 'eth1')`)
	w.exec(`INSERT INTO dhcp_segments (org_id, eye_id, interface, learning, learned_at) VALUES ('acme', 'east', 'eth0', false, $1), ('acme', 'east', 'eth1', true, NULL)`, at(0))
	w.exec(`INSERT INTO dhcp_servers (org_id, eye_id, interface, server, allowed, first_seen, last_seen) VALUES
		('acme', 'east', 'eth0', '192.0.2.1', true, $1, $1), ('acme', 'east', 'eth0', '192.0.2.66', false, $1, $1), ('acme', 'east', 'eth1', '198.51.100.1', true, $1, $1)`, at(0))
	w.exec(`INSERT INTO dhcp_given (org_id, eye_id, interface, server, network, what, ip, given_on)
		SELECT 'acme', 'east', x.iface, x.server, x.network::cidr, x.what, x.ip::inet, ($1::timestamptz AT TIME ZONE 'UTC')::date FROM (VALUES
			('eth0', '192.0.2.1', '`+a+`', 'dns', '192.0.2.53'), ('eth0', '192.0.2.1', '`+a+`', 'gateway', '192.0.2.1'), ('eth0', '192.0.2.66', '`+a+`', 'dns', '192.0.2.66'),
			('eth1', '198.51.100.1', '`+b+`', 'dns', '198.51.100.53')) x (iface, server, network, what, ip)`, at(0))
	heard := a + " [192.0.2.53] [192.0.2.1] 192.0.2.1"
	w.given("without a stranger, and not while it's still learning", "", 1, heard)
	w.exec(`UPDATE dhcp_segments SET learning = false, learned_at = $1`, at(1))
	w.given("once it has learned", "", 1, heard, b+" [198.51.100.53] [] 198.51.100.1")
	w.exec(`UPDATE dhcp_servers SET allowed = false WHERE interface = 'eth1'`)
	w.given("once somebody has taken a server off the list", "", 1, heard)

	w.scopes("one", 2, gives(a, 5, 95, false))
	w.given("a server that doesn't say", "", 2, heard)
	w.scopes("one", 17, giving(gives(a, 5, 95, false), `{"dns": ["192.0.2.54"], "gateways": ["192.0.2.1"]}`))
	w.given("a server that says so itself", "", 17, a+" [192.0.2.54] [192.0.2.1] DHCP 1")
	w.given("when that's too old", "", 9*24*60, heard)
	w.given("when both are", "", 32*24*60)
	w.exec(`DELETE FROM ranges WHERE range_id = 'office'`)
	w.given("an eye that isn't there any more", "", 9*24*60)
}
