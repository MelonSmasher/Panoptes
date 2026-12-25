//go:build integration

package ingest

import (
	"encoding/binary"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// someMAC returns the nth of many MACs.
func someMAC(n int) string {
	m := identity.MAC{0x00, 0x1b, 0x21}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n)) //nolint:gosec // a test's own count
	copy(m[3:], b[1:])
	return m.String()
}

func count(t *testing.T, w *world, what string) string {
	t.Helper()
	return w.query(t, `SELECT count(*) AS a FROM `+what)[0]
}

// A client that asks DHCP for an address is a device once it's heard in another way, or still
// asks a while later. Then everything that it said counts, from the start.
func TestIntegrationAskingIsntEnough(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	named := func(d *envelopev1.DhcpEvent) {
		d.Hostname, d.VendorClass, d.ServerIp = proto.String("alpha"), proto.String("example 1.0"), nil
	}
	const devices = `SELECT m.mac AS a, to_char(d.first_seen - $1::timestamptz, 'MI') AS b, n.name AS c, c.vendor_class AS d
		FROM devices d JOIN device_macs m USING (device_id) LEFT JOIN device_names n USING (device_id) LEFT JOIN dhcp_clients c ON c.mac = m.mac ORDER BY 1`
	want := func(what string, rows ...string) {
		t.Helper()
		got := w.query(t, devices, w.start)
		sameFacts(t, what, rows, got)
	}
	w.deliver(t, i, w.dhcp(w.at(0), discover, macA, named), w.dhcp(w.at(0.1), request, macA, named), w.dhcp(w.at(0), discover, macB, named), w.dhcp(w.at(0), discover, macC, named))
	want("after asking")
	w.deliver(t, i, w.dhcp(w.at(4), discover, macC, named))
	want("after asking for four minutes")

	w.deliver(t, i, w.arp(w.at(2), macA, "192.0.2.10"))
	a := macA + " 00 alpha example 1.0"
	want("one of them has an address", a)
	w.deliver(t, i, w.dhcp(w.at(6), discover, macB, named))
	want("another one goes on asking", a, macB+" 00 alpha example 1.0")
	w.want(t, "who's still waiting", `SELECT DISTINCT mac AS a FROM dhcp_askers`, macC)

	if err := i.tidy(t.Context(), "acme", w.at(4).Add(askersKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "who's waiting a day later", `SELECT DISTINCT mac AS a FROM dhcp_askers`)
}

// A virtual gateway's MAC never becomes a device, so nothing of it waits for that, and it doesn't
// matter in which order its messages come, or how often.
func TestIntegrationVirtualGatewaysDontWait(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const gateway = "00:00:5e:00:01:07"
	ask := func(minutes float64) *envelopev1.Envelope {
		return w.dhcp(w.at(minutes), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, gateway, func(d *envelopev1.DhcpEvent) {
			d.VendorClass = proto.String("router")
		})
	}
	for _, minutes := range []float64{0, 1, 20, 0} {
		w.deliver(t, i, ask(minutes))
		w.want(t, "who's waiting", `SELECT mac AS a FROM dhcp_askers`)
		w.want(t, "the clients", `SELECT mac AS a FROM dhcp_clients`)
		w.want(t, "the devices", `SELECT mac AS a FROM device_macs`)
	}
}

// An interface has room for so many new devices, and gets more over time. Known ones go on.
func TestIntegrationRoomForNewDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/28' WHERE range_id = 'office'`) // 16 addresses
	now := w.at(60)
	i := w.ingest(t, Config{NewDevices: 10, NewDevicesPerHour: 6, Now: func() time.Time { return now }})
	next := 0
	announce := func(n int) {
		t.Helper()
		var envs []*envelopev1.Envelope
		for range n {
			next++
			envs = append(envs, w.passive(now.Add(time.Duration(next)*time.Millisecond), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, someMAC(next), "", func(p *envelopev1.PassiveEvent) {
				p.Event = &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
					Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST, SenderMac: hw(someMAC(next)), SenderIp: addr("0.0.0.0"), TargetMac: make([]byte, 6), TargetIp: addr("192.0.2.2"),
				}}
			}))
		}
		w.deliver(t, i, envs...)
	}
	want := func(what, devices, refused string) {
		t.Helper()
		if got := count(t, w, "devices"); got != devices {
			t.Errorf("%s: %s devices, want %s", what, got, devices)
		}
		w.want(t, what, `SELECT refused AS a, refusing_since IS NOT NULL AS b FROM newcomer_budgets WHERE target = 'vlan30'`, refused)
	}
	announce(20)
	want("with room to spare", "20", "0 false")
	announce(20)
	want("over the limit", "26", "14 true")
	w.want(t, "what's left of the others", `SELECT count(*) AS a FROM device_macs WHERE mac = '`+someMAC(40)+`'`, "0")

	now = now.Add(20 * time.Minute)
	w.deliver(t, i, w.arp(now, someMAC(1), "192.0.2.3"))
	w.want(t, "a known device", `SELECT host(ip) AS a, mac AS b FROM bindings`, "192.0.2.3 "+someMAC(1))
	announce(5)
	want("twenty minutes later", "28", "17 true")
	w.want(t, "what people are told", `SELECT subject AS a, count(*) AS b FROM outbox WHERE subject LIKE '%overrun' GROUP BY 1`, "evt.acme.eye.overrun 1")
	w.deliver(t, i, on("vlan40", w.arp(now, macA, "192.0.2.9")))
	if got := count(t, w, "devices"); got != "29" {
		t.Errorf("%s devices, want one more from another interface", got)
	}

	now = now.Add(24 * time.Hour)
	announce(30)
	want("a day later", "55", "4 true") // as many as at first, and the count starts again
	w.want(t, "what people are told by then", `SELECT count(*) AS a FROM events WHERE type = 'eye.overrun'`, "2")
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/27' WHERE range_id = 'office'`)
	announce(20)
	want("with a larger range", "71", "8 true")
}

// One MAC can claim any number of addresses that are in no range.
func TestIntegrationRoomForNewAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `DELETE FROM ranges WHERE range_id = 'office'`)
	now := w.at(60)
	i := w.ingest(t, Config{NewDevices: 5, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
	var envs []*envelopev1.Envelope
	for n := range 60 {
		envs = append(envs, w.nd(now.Add(time.Duration(n)*time.Millisecond), macA, fmt.Sprintf("2001:db8:30::%x", n+1)))
	}
	w.deliver(t, i, envs...)
	if got := count(t, w, "addresses"); got != "20" {
		t.Errorf("%s addresses, want 20", got)
	}
	w.want(t, "their device", `SELECT mac AS a FROM device_macs`, macA)
	w.deliver(t, i, w.nd(now.Add(time.Minute), macB, "2001:db8:30::1"))
	w.want(t, "a known address, which can still change hands", `SELECT mac AS a FROM bindings WHERE ip = '2001:db8:30::1' AND closed_at IS NULL`, macB)
}

// Phones make up new addresses each time they connect. There's room for that where many devices are at home,
// and who's at home isn't up to whoever makes devices up.
func TestIntegrationMoreRoomWhereDevicesAreAtHome(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	now := w.at(0)
	i := w.ingest(t, Config{NewDevices: 20, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
	atHome := func(what string, want ...string) {
		t.Helper()
		if err := i.countAtHome(t.Context(), "acme", now); err != nil {
			t.Fatal(err)
		}
		w.want(t, what, `SELECT kind AS a, at_home AS b FROM newcomer_budgets ORDER BY 1`, want...)
	}
	var here []string
	for n := range 30 { // they answer the sweeps
		here = append(here, fmt.Sprintf("%s 192.0.2.%d", someMAC(n), 10+n))
	}
	w.deliver(t, i, w.sweep(now, here...))
	var others []*envelopev1.Envelope
	for n := range 40 { // these are only heard, or outside of the range
		others = append(others, w.arp(now.Add(time.Duration(n)*time.Millisecond), someMAC(100+n), fmt.Sprintf("192.0.2.%d", 100+n)))
		others = append(others, w.nd(now.Add(time.Duration(n)*time.Millisecond), someMAC(200+n), fmt.Sprintf("2001:db8:30::%x", 100+n)))
	}
	w.deliver(t, i, others...)
	atHome("on the first day", "eye 0", "interface 0")
	now = now.Add(25 * time.Hour)
	atHome("a day later", "eye 30", "interface 30")
	now = now.Add(24 * time.Hour)

	// What comes back in 24 hours is 24 times 4, and 30 times 12.
	w.exec(t, `UPDATE newcomer_budgets SET addresses = 0, filled_at = $1`, now)
	now = now.Add(24 * time.Hour)
	var envs []*envelopev1.Envelope
	for n := range 700 {
		envs = append(envs, w.nd(now.Add(time.Duration(n)*time.Millisecond), someMAC(n%30), fmt.Sprintf("2001:db8:40::%x", n+1)))
	}
	w.deliver(t, i, envs...)
	const got = `SELECT count(*) AS a FROM bindings WHERE ip <<= '2001:db8:40::/64'`
	w.want(t, "new addresses after a day", got, fmt.Sprint(24*4+30*12))
	refused := fmt.Sprint(700 - 24*4 - 30*12)
	w.want(t, "what there was no room for", `SELECT refused AS a, refused_addresses AS b FROM newcomer_budgets WHERE kind = 'interface'`, "0 "+refused)
	told := overruns(t, w)
	if len(told) != 1 || told[0].GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES || fmt.Sprint(told[0].GetRefused()) != refused || told[0].GetInterface() != "vlan30" || told[0].GetLoudestPercent() > 10 {
		t.Errorf("people were told %v", told)
	}
	// They turn up when they're seen again, as soon as there's room.
	now = now.Add(24 * time.Hour)
	for n := range envs {
		envs[n] = w.nd(now.Add(time.Duration(n)*time.Millisecond), someMAC(n%30), fmt.Sprintf("2001:db8:40::%x", n+1))
	}
	w.deliver(t, i, envs...)
	w.want(t, "seen again a day later", got, "700")

	now = now.Add(8 * 24 * time.Hour)
	atHome("when nobody has been seen for a week", "eye 0", "interface 0")
}

// Whoever has a stolen eye can make up as many devices as there's room for, have them answer, and wait. They
// don't count for more than the range has addresses. Nor does it help to name interfaces or IPv6 networks.
func TestIntegrationPatienceMakesNoMoreRoom(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/27' WHERE range_id = 'office'`) // 30 hosts, and as many devices for free as it has addresses
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'six', 'hq', 'lan', 'east', 'attached', '2001:db8:30::/64', 'vlan30')`)
	now := w.at(0).Add(-12 * 24 * time.Hour)
	i := w.ingest(t, Config{NewDevices: 100, NewDevicesPerHour: 50, Now: func() time.Time { return now }})
	for day := range 10 {
		var pairs []string
		var envs []*envelopev1.Envelope
		for n := range 30 { // others every day, so that they add up
			mac := someMAC(1000*day + n)
			pairs = append(pairs, fmt.Sprintf("%s 192.0.2.%d", mac, 1+n))
			for k := range 5 {
				envs = append(envs, w.nd(now.Add(time.Duration(n*5+k)*time.Millisecond), mac, fmt.Sprintf("2001:db8:30::%x:%x:%x", day, n, k+1)))
			}
			envs = append(envs, on(fmt.Sprintf("made-up-%d", n), w.arp(now.Add(time.Duration(n)*time.Millisecond), someMAC(1000*day+500+n), fmt.Sprintf("192.0.2.%d", 1+n))))
		}
		sweep := w.sweep(now, pairs...)
		sweep.GetSnapshot().Header.Target = rangeTarget("office", "192.0.2.0/27")
		w.deliver(t, i, sweep)
		w.deliver(t, i, envs...)
		now = now.Add(24 * time.Hour)
		if err := i.countAtHome(t.Context(), "acme", now); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "devices that are known by now", `SELECT count(*) > 500 AS a FROM devices WHERE first_seen < '`+now.Add(-24*time.Hour).Format(time.RFC3339)+`'`, "true")
	w.want(t, "what they count for", `SELECT DISTINCT kind AS a, at_home AS b FROM newcomer_budgets WHERE target IN ('vlan30', 'east') ORDER BY 1`, "eye 30", "interface 30")
	w.want(t, "at interfaces that nobody has set up", `SELECT DISTINCT at_home AS a FROM newcomer_budgets WHERE target LIKE 'made-up%'`, "0")
}

// One device can't use up the room of all others, also not where an IPv6 range has its addresses.
func TestIntegrationOneDeviceWithManyAddresses(t *testing.T) {
	t.Parallel()
	for _, ranged := range []bool{false, true} {
		t.Run(fmt.Sprintf("in a range %t", ranged), func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			if ranged {
				w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'six', 'hq', 'lan', 'east', 'attached', '2001:db8:30::/64', 'vlan30')`)
			}
			now := w.at(0)
			i := w.ingest(t, Config{NewDevices: 50, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
			w.deliver(t, i, w.sweep(now, macA+" 192.0.2.10", macB+" 192.0.2.11"))
			next := 0
			claim := func(mac string, n int) {
				t.Helper()
				var envs []*envelopev1.Envelope
				for range n {
					next++
					envs = append(envs, w.nd(now.Add(time.Duration(next)*time.Millisecond), mac, fmt.Sprintf("2001:db8:30::%x", next)))
				}
				w.deliver(t, i, envs...)
			}
			have := func(what, a, b string) {
				t.Helper()
				for mac, want := range map[string]string{macA: a, macB: b} {
					w.want(t, what+", "+mac, `SELECT count(*) AS a FROM bindings WHERE family(ip) = 6 AND mac = '`+mac+`'`, want)
				}
			}
			now = now.Add(2 * time.Hour)
			claim(macA, 40)
			claim(macA, 2000)
			claim(macB, 5)
			have("at once", "63", "5") // its IPv4 address was new today, too
			now = now.Add(25 * time.Hour)
			claim(macA, 2000)
			claim(macB, 5)
			have("a day later", "127", "10")
			told := overruns(t, w)
			if len(told) != 2 || told[0].GetKind() != eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES || identity.MAC(told[0].GetLoudestMac()).String() != macA || told[0].GetLoudestPercent() != 100 {
				t.Errorf("people were told %v", told)
			}
		})
	}
}

// An eye's total caps the new devices from all its interfaces together, so inventing interfaces
// gains nothing. A configured interface still has its own budget within the total.
func TestIntegrationEyeTotalForNewDevices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/28' WHERE range_id = 'office'`) // 16 addresses on vlan30
	now := w.at(60)
	i := w.ingest(t, Config{NewDevices: 100, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
	// Its total is NewDevices*(1 interface + 0 switches + 1) + 16 = 216.
	next := 0
	flood := func(iface string, n int) {
		t.Helper()
		var envs []*envelopev1.Envelope
		for range n {
			next++
			envs = append(envs, on(iface, w.arp(now.Add(time.Duration(next)*time.Millisecond), someMAC(next), "192.0.2.2")))
		}
		w.deliver(t, i, envs...)
	}
	for iface := range 30 {
		flood(fmt.Sprintf("vlan%d", 1000+iface), 150) // 30 invented interfaces, each over its own budget
	}
	got := count(t, w, "devices")
	if got != "216" {
		t.Errorf("%s devices from invented interfaces, want the eye total of 216", got)
	}
	w.want(t, "the eye's total is used up", `SELECT (devices < 1)::text AS a FROM newcomer_budgets WHERE kind = 'eye'`, "true")
}

// An event with many guests doesn't take the room of the office, on the same switch or on the same interface.
func TestIntegrationRoomForVisitors(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	now := w.at(60)
	i := w.ingest(t, Config{NewDevices: 10, NewDevicesPerHour: 1, Now: func() time.Time { return now }})
	w.exec(t, `UPDATE ranges SET cidr = '192.0.2.0/28' WHERE range_id = 'office'`) // 16 addresses
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.mark(t, "v1", "203.0.113.0/28", "{50}", w.at(1))
	const (
		who  = `SELECT (visitor_since IS NOT NULL)::text AS a, count(*) AS b FROM devices WHERE kind = 'mac' AND device_id NOT IN (SELECT device_id FROM device_macs WHERE mac IN ('` + printer + `', '` + pc + `', '` + pc2 + `')) GROUP BY 1 ORDER BY 1`
		left = `SELECT kind AS a, target AS b, refused AS c FROM newcomer_budgets WHERE refused > 0 ORDER BY 1, 2`
	)
	for k := range 14 {
		n.plug(someMAC(k), "access-1", 3, 50)
	}
	n.plug(macA, "access-1", 4, 30)
	n.plug(macB, "access-1", 5, 30)
	w.one(t, i, n.read(t, w, w.at(15), "access-1")...)
	w.want(t, "who's there after the event has begun", who, "false 2", "true 10")
	w.want(t, "whom there was no room for", left, "visitors access-1 4")
	if ev := w.lastEvent(t, "eye.overrun").GetEyeOverrun(); ev.GetInfrastructureDeviceId() != "access-1" || ev.GetEyeId() != "east" {
		t.Errorf("people hear of %v", ev)
	}

	// The same on an interface that has both. The visitors there have room for 10 and one for each address, which is 74.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'guests', 'hq', 'lan', 'east', 'attached', '203.0.113.0/26', 'vlan30')`)
	w.exec(t, `UPDATE visitor_networks SET cidr = '203.0.113.0/26'`)
	for wave := range 2 {
		now = w.at(float64(60 + 90*wave))
		var envs []*envelopev1.Envelope
		for k := range 60 {
			envs = append(envs, w.arp(now.Add(time.Duration(k)*time.Millisecond), someMAC(100+100*wave+k), fmt.Sprintf("203.0.113.%d", k+1)))
		}
		w.deliver(t, i, envs...)
	}
	var envs []*envelopev1.Envelope
	for k := range 5 {
		envs = append(envs, w.arp(now.Add(time.Duration(100+k)*time.Millisecond), someMAC(400+k), fmt.Sprintf("192.0.2.%d", k+5)))
	}
	w.deliver(t, i, envs...)
	got := w.query(t, who)
	if len(got) != 2 || got[0] != "false 7" {
		t.Errorf("the office has %q, want 7 of its own", got)
	}
	w.want(t, "whom there was no room for on the interface", `SELECT kind AS a, refused > 0 AS b FROM newcomer_budgets WHERE target = 'vlan30' ORDER BY 1`, "interface false", "visitors true")

	// One that has been in both needs room in the office, and there is some.
	w.deliver(t, i, w.arp(now.Add(200*time.Millisecond), someMAC(500), "203.0.113.61"), w.arp(now.Add(201*time.Millisecond), someMAC(500), "192.0.2.12"))
	w.want(t, "one that was among the guests first", `SELECT d.visitor_since IS NULL AS a FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+someMAC(500)+`'`, "true")
}
