//go:build integration

package server_test

import (
	"testing"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// Nobody asks what visitors are called, unless somebody wants that. What they say by themselves is heard.
func TestIntegrationNobodyAsksVisitors(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	k := newKeys(t)
	eye, err := enrollWith(t, dial(t, i), k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	// asks lists what it asks: each range by reverse DNS, and each interface by itself.
	asks := func(change string) map[string]bool {
		t.Helper()
		i.Tx(t, func(tx pgx.Tx) error {
			if _, err := tx.Exec(t.Context(), change); err != nil {
				return err
			}
			_, err := i.Configs.Write(t.Context(), tx, "acme", eye.GetEyeId(), 0)
			return err
		})
		got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		names := func(list []*enrollv1.Schedule) bool {
			for _, s := range list {
				if s.GetMethod() == reverseDNS {
					return !s.GetOff()
				}
			}
			t.Fatal("it doesn't say anything about reverse DNS")
			return false
		}
		out := map[string]bool{}
		for _, r := range got.GetRanges() {
			out[r.GetRangeId()] = names(r.GetSchedules())
		}
		for _, n := range got.GetInterfaces() {
			l := n.GetListening()
			if len(l.GetProtocols()) == 0 {
				t.Errorf("nobody listens on %s", n.GetName())
			}
			if l.GetQuiet() == (l.GetAskInterval() != nil) || !l.GetQuiet() != names(n.GetSchedules()) {
				t.Errorf("%s asks in one way and not in the other: %v", n.GetName(), n)
			}
			out[n.GetName()] = !l.GetQuiet()
		}
		return out
	}
	want := func(what string, got map[string]bool, quiet ...string) {
		t.Helper()
		if len(got) != 10 {
			t.Errorf("%s: %v", what, got)
		}
		for _, q := range quiet {
			if got[q] {
				t.Errorf("%s: %s asks", what, q)
			}
			delete(got, q)
		}
		for who, asks := range got {
			if !asks {
				t.Errorf("%s: %s doesn't ask", what, who)
			}
		}
	}
	want("before", asks(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '192.0.2.0/24', 'vlan30'),
		('acme', 'guests', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '198.51.100.0/25', 'vlan50'),
		('acme', 'lounge', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '198.51.100.128/25', 'vlan50'),
		('acme', 'office6', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '2001:db8:30::/64', 'vlan30'),
		('acme', 'guests6', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '2001:db8:50::/64', 'vlan50'),
		('acme', 'hotel6', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'attached', '2001:db8:60::/64', 'vlan60')`+
		`; INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor, tcp_ports) VALUES
		('acme', 'hotel', 'hq', 'home', (SELECT eye_id FROM eyes WHERE name = 'East'), 'routed', '203.0.113.0/24', '203.0.113.1', '{}')`+
		// Only a router says what's beside the hotel's IPv6 network.
		`; INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
			VALUES ('acme', 'router', 'router', '192.0.2.1', 'hq', 'home')`+
		`; INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
			('acme', 'router', 'home', '192.0.2.1', 30, 24), ('acme', 'router', 'home', '2001:db8:30::1', 30, 64), ('acme', 'router', 'home', 'fe80::1', 30, 64),
			('acme', 'router', 'home', '203.0.113.129', 60, 24), ('acme', 'router', 'home', '2001:db8:60::1', 60, 64), ('acme', 'router', 'home', 'fe80::2', 60, 64)`))
	mark := func(cidr string) string {
		return `INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'v' || (SELECT count(*) FROM visitor_networks), 'home', '` + cidr + `', now())`
	}
	want("a network on an interface that has another one too", asks(mark("198.51.100.0/25")), "guests", "guests6", "vlan50")
	want("a part of a network", asks(mark("203.0.113.0/26")), "guests", "guests6", "vlan50", "hotel", "hotel6", "vlan60")
	want("when somebody wants to know", asks(`UPDATE visitor_networks SET ask_names = true`))
	want("without the marks", asks(`UPDATE visitor_networks SET ask_names = false, removed_at = now()`))
}
