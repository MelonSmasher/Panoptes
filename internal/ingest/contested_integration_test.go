//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// fight is an address that's swept every half hour, and what answers there.
type fight struct {
	*world
	n     *lan
	i     *Ingest
	clock time.Time
	ip    string
}

// newFight has some switches polled, from an hour before.
func newFight(t *testing.T, ip string, polled ...string) *fight {
	t.Helper()
	f := &fight{world: newWorld(t), n: office(), ip: ip}
	f.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
	f.i = f.ingest(t, Config{Now: func() time.Time { return f.clock }})
	f.clock = f.at(-61)
	if err := f.i.syncCoverage(t.Context(), "acme", f.clock); err != nil {
		t.Fatal(err)
	}
	f.n.registerAt(t, f.world, f.at(-60), polled...)
	return f
}

// seen has an eye hear who has the address, by ARP.
func (f *fight) seen(t *testing.T, minute float64, eye, mac, ip string) {
	t.Helper()
	f.clock = f.at(minute + 0.5)
	env := f.arp(f.at(minute), mac, ip)
	if eye == "west" {
		env = on("eth1", env)
		env.Producer.ProducerId = eye
	}
	f.one(t, f.i, env)
}

// turns has two MACs answer for the address by turns, for an hour, and then both of them in sweeps. Switches
// are read meanwhile, as they always are.
func (f *fight) turns(t *testing.T, eyes, macs [2]string, polled ...string) {
	t.Helper()
	for m := 0.0; m < 60; m += 2 {
		n := int(m/2) % 2
		f.seen(t, m, eyes[n], macs[n], f.ip)
		if int(m)%20 == 10 {
			f.read(t, m+1, polled...)
		}
	}
	f.clock = f.at(92)
	f.one(t, f.i, f.sweep(f.at(90), macs[0]+" "+f.ip, macs[1]+" "+f.ip))
	f.read(t, 95, polled...)
}

func (f *fight) read(t *testing.T, minute float64, names ...string) {
	t.Helper()
	if len(names) > 0 {
		f.clock = f.at(minute + 1)
		f.one(t, f.i, f.n.read(t, f.world, f.at(minute), names...)...)
	}
}

// says is a conflict in short: who the event is about, whose address it is, and each side.
func (f *fight) says(t *testing.T) string {
	t.Helper()
	ev := f.lastEvent(t, "device.ip_conflict")
	kind := func(id string) string {
		if id == "" {
			return "nobody"
		}
		return f.query(t, `SELECT coalesce((SELECT i.name FROM infrastructure_devices i WHERE i.device_id = $1), (SELECT min(mac::text) FROM device_macs WHERE device_id = $1), 'unknown') AS a`, id)[0]
	}
	c := ev.GetDeviceIpConflict()
	out := []string{"about " + kind(ev.GetDeviceId()), "at " + kind(c.GetPolledDeviceId()) + "'s address"}
	var sides []string
	for _, h := range c.GetHosts() {
		side := kind(h.GetDeviceId())
		if g := h.GetGateway(); g != nil {
			side = fmt.Sprintf("%s %d", strings.ToLower(strings.TrimPrefix(g.GetProtocol().String(), "PROTOCOL_")), g.GetGroup())
		}
		sides = append(sides, side)
	}
	slices.Sort(sides)
	if c.GetDisputed() {
		sides = append(sides, "and only the eyes disagree")
	}
	return strings.Join(append(out, sides...), ", ")
}

const conflicts = `SELECT (SELECT count(*) FROM events WHERE type = 'device.ip_conflict') AS a, (SELECT count(*) FROM events WHERE type = 'device.ip_changed') AS b`

// Nobody heard of it when somebody answered for a gateway's address, in turns with it.
func TestIntegrationSomebodyAnswersForAGateway(t *testing.T) {
	t.Parallel()
	both := [2]string{"east", "east"}
	for name, tt := range map[string]struct {
		ip     string
		macs   func(n *lan) [2]string
		eyes   [2]string
		claims bool // whether core-1 lists the address without a MAC of its own for it
		polled []string
		want   string
	}{
		"VRRP and a host": {ip: "192.0.2.254", eyes: both, macs: func(*lan) [2]string { return [2]string{vrrp10, macA} },
			want: "about " + macA + ", at nobody's address, " + macA + ", vrrp4 10"},
		"VRRP and HSRP": {ip: "192.0.2.254", eyes: both, macs: func(*lan) [2]string { return [2]string{vrrp10, hsrp5} },
			want: "about nobody, at nobody's address, hsrp1 5, vrrp4 10"},
		"two hosts": {ip: "192.0.2.254", eyes: both, macs: func(*lan) [2]string { return [2]string{macB, macA} },
			want: "about " + macB + ", at nobody's address, " + macA + ", " + macB},
		"VRRP with a polled router behind it, and a host": {ip: "192.0.2.254", eyes: both, claims: true, polled: []string{"core-1"},
			macs: func(*lan) [2]string { return [2]string{vrrp10, macA} }, want: "about " + macA + ", at nobody's address, " + macA + ", vrrp4 10"},
		"a polled router": {ip: "192.0.2.1", eyes: both, polled: []string{"core-1"},
			macs: func(n *lan) [2]string { return [2]string{n.boxes["core-1"].mac(0), macA} }, want: "about core-1, at core-1's address, " + macA + ", core-1"},
		"a polled router, and the host is there first": {ip: "192.0.2.1", eyes: both, polled: []string{"core-1"},
			macs: func(n *lan) [2]string { return [2]string{macA, n.boxes["core-1"].mac(0)} }, want: "about core-1, at core-1's address, " + macA + ", core-1"},
		"a polled router, by two eyes": {ip: "192.0.2.1", eyes: [2]string{"east", "west"}, polled: []string{"core-1"},
			macs: func(n *lan) [2]string { return [2]string{n.boxes["core-1"].mac(0), macA} }, want: "about core-1, at core-1's address, " + macA + ", core-1, and only the eyes disagree"},
		"another address of a polled router": {ip: "192.0.2.254", eyes: both, claims: true, polled: []string{"core-1"},
			macs: func(n *lan) [2]string { return [2]string{n.boxes["core-1"].mac(0), macA} }, want: "about core-1, at core-1's address, " + macA + ", core-1"},

		"a router behind VRRP that also answers itself, polled": {ip: "192.0.2.254", eyes: both, claims: true, polled: []string{"core-1"},
			macs: func(n *lan) [2]string { return [2]string{vrrp10, n.boxes["core-1"].mac(0)} }},
		"the same, and nobody polls it": {ip: "192.0.2.254", eyes: both,
			macs: func(n *lan) [2]string { return [2]string{vrrp10, n.boxes["core-1"].mac(0)} }, want: "about 02:00:5e:01:00:00, at nobody's address, 02:00:5e:01:00:00, vrrp4 10"},
		"two polled routers that share an address without a virtual MAC": {ip: "192.0.2.254", eyes: both, claims: true, polled: []string{"core-1", "access-1"},
			macs: func(n *lan) [2]string { return [2]string{n.boxes["core-1"].mac(0), n.boxes["access-1"].mac(0)} }},
		"a switch that doesn't list what answers": {ip: "192.0.2.1", eyes: both, polled: []string{"core-1"},
			macs: func(*lan) [2]string { return [2]string{"02:00:5e:01:00:aa", "02:00:5e:01:00:aa"} }},
		"two forwarders of the same GLBP group": {ip: "192.0.2.254", eyes: both, macs: func(*lan) [2]string { return [2]string{"00:07:b4:00:0a:01", "00:07:b4:00:0a:02"} }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFight(t, tt.ip, tt.polled...)
			core := f.n.boxes["core-1"]
			if tt.claims {
				core.claims = [][2]string{{core.mac(0), tt.ip}}
				if access := f.n.boxes["access-1"]; slices.Contains(tt.polled, "access-1") {
					access.claims = [][2]string{{access.mac(0), tt.ip}}
				}
			}
			f.read(t, -30, tt.polled...)
			f.turns(t, tt.eyes, tt.macs(f.n), tt.polled...)
			if tt.want == "" {
				f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "0 0")
				return
			}
			f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "1 0")
			if got := f.says(t); got != tt.want {
				t.Errorf("the conflict is %q, want %q", got, tt.want)
			}
			if slices.Contains(tt.polled, "core-1") {
				f.want(t, "whose the other one is", `SELECT d.kind AS a FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac = '`+macA+`'`, "mac")
				f.want(t, "whose it's said to be for a while", `SELECT count(*) AS a FROM bindings b JOIN devices d USING (org_id, device_id) WHERE d.kind = 'infrastructure' AND '`+macA+`' = ANY (b.earlier_macs || b.mac)`, "0")
			}
		})
	}
}

// The same group that answers from another port is a failover, and so is an address that goes from one router's
// own MAC to the other's, once.
func TestIntegrationFailoverIsNoConflict(t *testing.T) {
	t.Parallel()
	for name, change := range map[string][2]string{"VRRP": {vrrp10, vrrp10}, "without a virtual MAC": {macA, macB}, "from its own MAC to VRRP": {macA, vrrp10}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFight(t, "192.0.2.254")
			for m := 0.0; m < 240; m += 10 {
				f.seen(t, m, "east", change[int(m)/120], f.ip)
			}
			f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "0 0")
			f.want(t, "who has the address", `SELECT mac AS a FROM bindings WHERE closed_at IS NULL`, change[1])
		})
	}
}

// A polled router gets another network card. Until it's read, that one is a stranger there. Then it's the
// router's.
func TestIntegrationPolledRouterGetsAnotherCard(t *testing.T) {
	t.Parallel()
	f := newFight(t, "192.0.2.1", "core-1")
	core := f.n.boxes["core-1"]
	old := core.mac(0)
	f.read(t, -30, "core-1")
	for m := 0.0; m < 60; m += 10 {
		f.seen(t, m, "east", old, f.ip)
	}
	core.number = 77 // which is in its MACs
	for m := 60.0; m < 240; m += 10 {
		f.seen(t, m, "east", core.mac(0), f.ip)
		if int(m)%30 == 0 {
			f.read(t, m+2, "core-1")
		}
	}
	f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "0 0")
	f.want(t, "whose the new one is", `SELECT i.name AS a FROM device_macs m JOIN infrastructure_devices i USING (org_id, device_id) WHERE m.mac = '`+core.mac(0)+`'`, "core-1")
	f.want(t, "who has the address", `SELECT i.name AS a, b.mac AS b FROM bindings b JOIN infrastructure_devices i USING (org_id, device_id) WHERE b.closed_at IS NULL AND b.ip = '192.0.2.1'`, "core-1 "+core.mac(0))
}

// Once a host has a router's second address for good, it's the host's.
func TestIntegrationAddressGoesFromARouterToAHost(t *testing.T) {
	t.Parallel()
	f := newFight(t, "192.0.2.254", "core-1")
	core := f.n.boxes["core-1"]
	core.claims = [][2]string{{core.mac(0), f.ip}}
	f.read(t, -30, "core-1")
	f.seen(t, 0, "east", core.mac(0), f.ip)
	core.claims = nil
	for m := 10.0; m < 240; m += 10 {
		f.seen(t, m, "east", macA, f.ip)
	}
	f.want(t, "conflicts, and addresses that seem to have changed", conflicts, "0 0")
	f.want(t, "who has the address", `SELECT mac AS a FROM bindings WHERE closed_at IS NULL AND ip = '`+f.ip+`'`, macA)
}
