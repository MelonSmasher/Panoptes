//go:build integration

package api

import (
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// probably returns what's asked about some devices: the MAC address of the other one, and why.
func (b *browser) probably(ids ...string) (out []string) {
	b.f.t.Helper()
	for _, p := range call(b.f.t, b.same().ListLikelySame, &apiv1.ListLikelySameRequest{DeviceIds: ids}).GetPairs() {
		why := []string{p.GetOtherMac()[15:]}
		if p.GetEye() != nil {
			why = append(why, "says "+p.GetEye().GetName())
		}
		if len(p.GetSharedIps()) > 0 {
			why = append(why, "shares "+strings.Join(p.GetSharedIps(), " and "))
		}
		if l := p.GetListed(); l != nil {
			who := "is listed"
			if l.GetByOther() {
				who = "lists it"
			}
			why = append(why, fmt.Sprintf("%s as %q at %s", who, l.GetInterface(), l.GetIp()))
		}
		if p.GetName() != "" {
			why = append(why, "is called "+p.GetName())
		}
		out = append(out, strings.Join(why, ", "))
	}
	return out
}

func (b *browser) wantProbably(what, id string, want ...string) {
	b.f.t.Helper()
	if got := b.probably(id); !slices.Equal(got, want) {
		b.f.t.Errorf("%s, it asks about %q, want %q", what, got, want)
	}
}

// contest has two devices answer for some addresses in turns. The first one has them.
func (f *fixture) contest(org, holder, other string, ips ...string) {
	f.t.Helper()
	for _, ip := range ips {
		f.exec(`UPDATE bindings SET contested = true, device_id = $3, mac = (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $3 LIMIT 1) WHERE org_id = $1 AND ip = $2::text::inet AND closed_at IS NULL`, org, ip, holder)
		f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, last_bound, last_observed, source_interval, sources, relevant_until)
			SELECT b.org_id, $4, b.address_space_id, b.ip, (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $3 LIMIT 1), $3, 0, b.opened_at, b.last_bound, 'contested', b.last_bound, b.last_bound,
				b.source_interval, b.sources, b.last_bound FROM bindings b WHERE b.org_id = $1 AND b.ip = $2::text::inet AND b.closed_at IS NULL`, org, ip, other, other+" at "+ip)
	}
}

// Two that answer for each other's addresses are mostly one computer with two network cards. One address says
// nothing, and a router's address is never taken for harmless.
func TestIntegrationProbablyTwoCards(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.ranged("acme", "r", "lan", "10.0.0.0/24", "eth0")
	two := func(n int) (a, b string, ips []string) {
		t.Helper()
		macs := []string{fmt.Sprintf("00:00:5e:00:53:%da", n), fmt.Sprintf("00:00:5e:00:53:%db", n)}
		for i := range 3 {
			ips = append(ips, fmt.Sprintf("10.0.0.%d%d", n, i))
		}
		for _, org := range []string{"acme", "other"} {
			f.sees(org, f.clock.now().Add(-time.Hour), host{mac: macs[0], ip: ips[0]}, host{mac: macs[1], ip: ips[1]}, host{mac: macs[1], ip: ips[2]})
		}
		return f.having("acme", macs[0]), f.having("acme", macs[1]), ips
	}
	b := f.as("acme-member")

	one, other, ips := two(1)
	f.contest("acme", one, other, ips[0])
	b.wantProbably("while they share one address", one)
	f.contest("acme", other, one, ips[1])
	b.wantProbably("once they share two", one, "1b, shares 10.0.0.10 and 10.0.0.11")
	b.wantProbably("the other way round", other, "1a, shares 10.0.0.10 and 10.0.0.11")
	if got := f.as("other-member").probably(f.having("other", "00:00:5e:00:53:1a")); len(got) != 0 {
		t.Errorf("another organization is asked about %q", got)
	}
	k := call(t, b.same().KeepApart, &apiv1.KeepApartRequest{DeviceId: other, OtherDeviceId: one})
	b.wantProbably("once somebody has said that they're two", one)
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: k.GetDecisionId()})
	f.exec(`UPDATE bindings SET contested = false WHERE org_id = 'acme' AND ip = '10.0.0.11' AND closed_at IS NULL`)
	b.wantProbably("once one of the conflicts is over", one)

	for n, tt := range []struct{ what, sql string }{
		{"one of the addresses is a router's that's read", `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', $1::text::inet, $2)
			ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET router_device_id = EXCLUDED.router_device_id`},
		{"one of the addresses is an eye's gateway", `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, said_at) SELECT 'acme', 'east', 'eth0', $1::text::inet, now() WHERE $2 <> ''`},
		{"one of them answers for others", `INSERT INTO responders (org_id, address_space_id, mac, kind, eye_id, target, since, last_seen)
			SELECT 'acme', 'lan', mac, 'proxy_arp', 'east', 'r', now(), now() FROM device_macs WHERE org_id = 'acme' AND device_id = $2 AND $1 <> ''`},
	} {
		one, other, ips := two(n + 2)
		f.contest("acme", one, other, ips...)
		b.wantProbably("before "+tt.what, one, fmt.Sprintf("%db, shares %s", n+2, strings.Join(ips, " and ")))
		f.exec(tt.sql, ips[2], other)
		b.wantProbably("if "+tt.what, one)
		b.wantProbably("the other way round, if "+tt.what, other)
	}
}

// Only the computer that an eye runs on knows which network cards are its own. The eye's word is worth a question, and
// only about what's around it.
func TestIntegrationProbablyTheEyesComputer(t *testing.T) {
	t.Parallel()
	const near, far, further, stranger = "00:00:5e:00:53:21", "00:00:5e:00:53:22", "00:00:5e:00:53:23", "00:00:5e:00:53:24"
	f := newFixture(t, withKey(t))
	f.networks()
	f.viewer()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan')`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	f.ranged("acme", "r", "lan", "10.0.0.0/24", "eth0")
	eye := f.enrolled("acme", "east")
	call(t, f.as("acme-admin").settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives it a config
	says := func(macs ...string) {
		t.Helper()
		f.clock.advance(time.Minute)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
			for _, m := range macs {
				hw, err := net.ParseMAC(m)
				if err != nil {
					t.Fatal(err)
				}
				h.OwnMacs = append(h.OwnMacs, hw)
			}
		}))
	}
	for _, org := range []string{"acme", "other"} {
		f.sees(org, f.clock.now().Add(-time.Hour), host{mac: near, ip: "10.0.0.31"}, host{mac: far, ip: "10.7.0.31"}, host{mac: further, ip: "10.8.0.31"}, host{mac: stranger, ip: "10.0.0.99"})
	}
	b, id := f.as("acme-viewer"), func(mac string) string { return f.having("acme", mac) }
	b.wantProbably("before the eye has said anything", id(near))
	f.exec(`UPDATE devices SET last_seen = last_seen + interval '1 minute' WHERE device_id = $1`, id(further))
	says(near, far, further, "01:00:5e:00:53:01", "00:00:00:00:00:00", near)
	b.wantProbably("the one in the eye's range", id(near), "23, says acme East", "22, says acme East")
	// Neither of these two is in one of its ranges. They're asked about with the first one.
	b.wantProbably("another one", id(far), "21, says acme East")
	b.wantProbably("somebody else", id(stranger))
	if got := f.as("other-member").probably(f.having("other", near)); len(got) != 0 {
		t.Errorf("another organization is asked about %q", got)
	}
	says()
	b.wantProbably("when the eye can't read them", id(near), "23, says acme East", "22, says acme East")

	// What it doesn't have a say in. Each is taken back afterwards.
	for _, tt := range []struct{ what, do, undo string }{
		{"no device is in its ranges", `UPDATE ranges SET cidr = '10.0.1.0/24' WHERE range_id = 'r'`, `UPDATE ranges SET cidr = '10.0.0.0/24' WHERE range_id = 'r'`},
		{"the one in its range answers for others", `INSERT INTO responders (org_id, address_space_id, mac, kind, eye_id, target, since, last_seen) VALUES ('acme', 'lan', '` + near + `', 'proxy_arp', 'east', 'r', now(), now())`, `DELETE FROM responders`},
		{"the one in its range is there with another MAC address", `UPDATE bindings SET mac = '00:00:5e:00:53:2f' WHERE org_id = 'acme' AND ip = '10.0.0.31'`, `UPDATE bindings SET mac = '` + near + `' WHERE org_id = 'acme' AND ip = '10.0.0.31'`},
		{"its ranges are at another site", `UPDATE ranges SET site_id = 'mill' WHERE range_id = 'r'`, `UPDATE ranges SET site_id = 'hq' WHERE range_id = 'r'`},
		{"its ranges are in another address space", `UPDATE ranges SET address_space_id = 'lab' WHERE range_id = 'r'`, `UPDATE ranges SET address_space_id = 'lan' WHERE range_id = 'r'`},
		{"it's been shut out", `UPDATE eye_keys SET revoked_at = now() WHERE org_id = 'acme' AND eye_id = 'east'`, `UPDATE eye_keys SET revoked_at = NULL WHERE org_id = 'acme' AND eye_id = 'east'`},
	} {
		f.exec(tt.do)
		b.wantProbably("if "+tt.what, id(near))
		b.wantProbably("if "+tt.what, id(far))
		f.exec(tt.undo)
		b.wantProbably("after that", id(near), "23, says acme East", "22, says acme East")
	}
	// One of them is at another site, or somewhere that only another eye looks. The others still count.
	for _, tt := range []struct{ what, do, undo string }{
		{"one is at another site", `UPDATE devices SET site_id = 'mill' WHERE org_id = 'acme' AND device_id = '` + id(far) + `'`, `UPDATE devices SET site_id = 'hq' WHERE org_id = 'acme' AND device_id = '` + id(far) + `'`},
		{"nobody knows where one is", `UPDATE devices SET site_id = NULL WHERE org_id = 'acme' AND device_id = '` + id(far) + `'`, `UPDATE devices SET site_id = 'hq' WHERE org_id = 'acme' AND device_id = '` + id(far) + `'`},
		{"one has no address", `UPDATE bindings SET closed_at = last_observed, close_reason = 'absent', relevant_until = last_observed WHERE org_id = 'acme' AND ip = '10.7.0.31'`, `UPDATE bindings SET closed_at = NULL, close_reason = NULL, relevant_until = NULL WHERE org_id = 'acme' AND ip = '10.7.0.31'`},
		{"one is where another eye looks", `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'theirs', 'hq', 'lan', 'west', 'routed', '10.7.0.0/16', '10.7.0.1')`, `SELECT`},
	} {
		f.exec(tt.do)
		b.wantProbably("if "+tt.what, id(near), "23, says acme East")
		b.wantProbably("if "+tt.what, id(far))
		f.exec(tt.undo)
	}
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'both', 'hq', 'lan', 'east', 'routed', '10.7.0.0/24', '10.7.0.1')`)
	b.wantProbably("if both eyes look there", id(near), "23, says acme East", "22, says acme East")
	b.wantProbably("now that it's in a range too", id(far), "23, says acme East", "21, says acme East")

	// A person's no counts for more than the eye's word, whatever it goes on to say.
	m := f.as("acme-member")
	call(t, m.same().KeepApart, &apiv1.KeepApartRequest{DeviceId: id(near), OtherDeviceId: id(further)})
	for range 3 {
		says(near, far)
		says(near, far, further)
	}
	b.wantProbably("after somebody has said no", id(near), "22, says acme East")

	// What's one by now is asked about as one.
	call(t, m.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: id(near), OtherDeviceId: id(far)})
	b.wantProbably("after somebody has said yes", id(near))
	b.wantProbably("the one that's left, which isn't one with a part of it", id(further))

	says(near, stranger)
	b.wantProbably("once it names another one", id(stranger), "21, says acme East")
	f.exec(`INSERT INTO eye_networks (org_id, range_id, eye_id, cidr, since) VALUES ('acme', 'both', 'east', '10.7.0.0/24', now())`)
	call(t, f.as("acme-admin").eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
	b.wantProbably("once it's been shut out", id(stranger))
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_cards`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d of its cards are remembered (%v)", left, err)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_networks`).Scan(&left); err != nil || left != 0 {
		t.Errorf("who was around it is remembered for %d networks (%v)", left, err)
	}
}

// A gateway that's read lists the MAC address of a host as an interface's, and the address where an eye has seen that. If
// ingest can't tell whether the two are one, people are asked, from either side.
func TestIntegrationProbablyAnInterface(t *testing.T) {
	t.Parallel()
	const gateway, host1, host2 = "00:00:5e:00:53:51", "00:00:5e:00:53:52", "00:00:5e:00:53:53"
	f := newFixture(t)
	f.networks()
	for _, org := range []string{"acme", "other"} {
		f.sees(org, f.clock.now().Add(-time.Hour), host{mac: gateway, ip: "10.9.0.1"}, host{mac: host1, ip: "10.0.0.52"}, host{mac: host2, ip: "10.0.0.53"})
	}
	gw, one, two := f.having("acme", gateway), f.having("acme", host1), f.having("acme", host2)
	f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = 'acme' AND device_id = $1`, gw)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES ('acme', 'gw', 'Gateway', '10.9.0.1', 'hq', 'lan', $1)`, gw)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, mac) VALUES ('acme', 'gw', 'ge-0/0/1', 1, 6, true, $1::text::macaddr)`, host1)
	b := f.as("acme-member")
	f.exec(`INSERT INTO infrastructure_claims (org_id, infrastructure_device_id, mac, first_at) VALUES ('acme', 'gw', $1::text::macaddr, now()), ('acme', 'gw', $2::text::macaddr, now())`, host1, host2)
	b.wantProbably("if it's surely somebody else's", gw)
	ask := func(mac, space, ip string) {
		f.exec(`UPDATE infrastructure_claims SET listed_space_id = $2, listed_ip = $3::text::inet WHERE mac = $1::text::macaddr`, mac, space, ip)
	}
	ask(host1, "lan", "10.0.0.52")
	b.wantProbably("on the host's page", one, `51, lists it as "ge-0/0/1" at 10.0.0.52`)
	b.wantProbably("on the gateway's page", gw, `52, is listed as "ge-0/0/1" at 10.0.0.52`)
	b.wantProbably("about the other host", two)
	if got := f.as("other-member").probably(f.having("other", host1)); len(got) != 0 {
		t.Errorf("another organization is asked about %q", got)
	}
	ask(host2, "lan", "10.0.0.53")
	b.wantProbably("if it doesn't say what the interface is called", two, `51, lists it as "" at 10.0.0.53`)

	// Somebody has split the MAC address off in one address space, and the device lists it in another one.
	f.exec(`UPDATE device_macs SET address_space_id = 'lab' WHERE org_id = 'acme' AND mac = $1::text::macaddr`, host2)
	b.wantProbably("in another address space", two)
	f.exec(`UPDATE device_macs SET address_space_id = '' WHERE org_id = 'acme' AND mac = $1::text::macaddr`, host2)

	// What people say counts for more.
	no := call(t, b.same().KeepApart, &apiv1.KeepApartRequest{DeviceId: one, OtherDeviceId: gw})
	b.wantProbably("once somebody has said that they're two", one)
	b.wantProbably("the other way round", gw, `53, is listed as "" at 10.0.0.53`)
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: no.GetDecisionId()})
	yes := call(t, b.same().MergeDevices, &apiv1.MergeDevicesRequest{DeviceId: one, OtherDeviceId: gw})
	if yes.GetDeviceId() != gw {
		t.Errorf("%s stayed, want the gateway, %s", yes.GetDeviceId(), gw)
	}
	b.wantProbably("once somebody has said that they're one", gw, `53, is listed as "" at 10.0.0.53`)
	call(t, b.same().UndoDecision, &apiv1.UndoDecisionRequest{DecisionId: yes.GetDecisionId()})
	b.wantProbably("once that's undone", one, `51, lists it as "ge-0/0/1" at 10.0.0.52`)
}

// There can be several reasons for the same two. The best ones come first.
func TestIntegrationProbablyForSeveralReasons(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.ranged("acme", "r", "lan", "10.0.0.0/24", "eth0")
	f.enrolled("acme", "east")
	last := f.clock.now().Add(-time.Hour)
	f.sees("acme", last, host{mac: "00:00:5e:00:53:41", ip: "10.0.0.41", name: "depot"}, host{mac: "00:00:5e:00:53:42", ip: "10.0.0.42", name: "depot"}, host{mac: "00:00:5e:00:53:42", ip: "10.0.0.43"})
	f.sees("acme", last.Add(30*time.Second), host{mac: "00:00:5e:00:53:44", ip: "10.0.0.44"}, host{mac: "00:00:5e:00:53:44", ip: "10.0.0.45"})
	f.sees("acme", last.Add(time.Minute), host{mac: "00:00:5e:00:53:46", ip: "10.0.0.46", name: "depot"}) // seen last
	one, two, three := f.having("acme", "00:00:5e:00:53:41"), f.having("acme", "00:00:5e:00:53:42"), f.having("acme", "00:00:5e:00:53:44")
	b := f.as("acme-member")
	b.wantProbably("by name", one, "46, is called depot", "42, is called depot")
	f.contest("acme", three, one, "10.0.0.44", "10.0.0.45")
	f.contest("acme", two, one, "10.0.0.42", "10.0.0.43")
	b.wantProbably("by address too", one, "44, shares 10.0.0.44 and 10.0.0.45", "42, shares 10.0.0.42 and 10.0.0.43, is called depot", "46, is called depot")
	f.exec(`INSERT INTO eye_cards (org_id, eye_id, mac, since) VALUES ('acme', 'east', '00:00:5e:00:53:41', now()), ('acme', 'east', '00:00:5e:00:53:42', now())`)
	b.wantProbably("by the eye's word too", one, "42, says acme East, shares 10.0.0.42 and 10.0.0.43, is called depot", "44, shares 10.0.0.44 and 10.0.0.45", "46, is called depot")
}
