//go:build integration

package ingest

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// In these stories, macB is a device whose owner means no good. It can say anything about anybody, but
// it can't send with another MAC than its own. A switch or an access point can see to that.

func srvRecord(name, target string, port uint32) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: name, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV, Section: answer, TtlSeconds: 4500, CacheFlush: true,
		Data: &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{Port: port, Target: target}}}
}

func manyServices(from, n int, target string) (list []*envelopev1.MdnsRecord) {
	for k := range n {
		list = append(list, srvRecord(fmt.Sprintf("s%d._x._tcp.local.", from+k), target, 80))
	}
	return list
}

// One packet can name a host with the addresses of the whole network, and a hundred services on it.
func TestIntegrationOneDeviceDoesNotGiveEveryoneItsServices(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	pairs := []string{macB + " 192.0.2.50"}
	var records []*envelopev1.MdnsRecord
	for n := range 40 {
		pairs = append(pairs, fmt.Sprintf("00:00:5e:00:53:%02x 192.0.2.%d", 0x80+n, 100+n))
		records = append(records, aRecord("h.local.", fmt.Sprintf("192.0.2.%d", 100+n)))
	}
	w.deliver(t, i, w.sweep(w.at(0), pairs...))
	records = append(records, manyServices(0, 50, "h.local.")...)
	const has = `SELECT count(DISTINCT device_id) AS a, count(*) AS b FROM public.passive_services WHERE org_id = 'acme'`
	w.deliver(t, i, w.mdns(w.at(1), macB, "192.0.2.50", records...))
	w.want(t, "who has the services", has, "0 0")
	w.deliver(t, i, w.mdns(w.at(2), macB, "192.0.2.50", append(records, aRecord("h.local.", "192.0.2.50"))...))
	w.want(t, "who has them if one of the addresses is its own", has, "1 50")

	// A host with a few addresses that aren't known to belong together is still there with each.
	w.deliver(t, i, w.mdns(w.at(3), macA, "192.0.2.100", aRecord("two.local.", "192.0.2.100"), aRecord("two.local.", "192.0.2.101"), srvRecord("two._y._tcp.local.", "two.local.", 81)))
	w.want(t, "who has a service at two addresses", `SELECT host(ip) AS a FROM passive_services WHERE port = 81 ORDER BY 1`, "192.0.2.100", "192.0.2.101")
}

// However many services a device announces, it only gets so many, and a message about its host isn't a
// reason to write all of them again.
func TestIntegrationOneDeviceDoesNotKeepIngestWriting(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macB, "192.0.2.50"))
	for n := range 8 {
		w.deliver(t, i, w.mdns(w.at(1).Add(time.Duration(n)*time.Second), macB, "192.0.2.50", manyServices(100*n, 100, "h.local.")...))
	}
	about := func(at time.Time) { w.deliver(t, i, w.mdns(at, macB, "192.0.2.50", aRecord("h.local.", "192.0.2.50"))) }
	about(w.at(2))
	w.want(t, "the services", `SELECT count(*) AS a FROM public.passive_services WHERE org_id = 'acme'`, fmt.Sprint(maxServices))
	before := w.query(t, `SELECT md5(string_agg(xmin::text, ',' ORDER BY instance)) AS a FROM public.passive_services WHERE org_id = 'acme'`)
	for n := range 5 {
		about(w.at(2).Add(time.Duration(n+1) * time.Second))
	}
	w.want(t, "the rows after a few more messages", `SELECT md5(string_agg(xmin::text, ',' ORDER BY instance)) AS a FROM public.passive_services WHERE org_id = 'acme'`, before...)
	about(w.at(4))
	w.want(t, "a minute later", `SELECT count(*) AS a FROM passive_services WHERE last_seen = '`+w.at(4).Format(time.RFC3339)+`'`, fmt.Sprint(maxServices))
}

// A device that announces many services doesn't hold up everybody else's messages, even while Postgres
// doesn't know that they're many. It plans without looking at the values once it has seen a statement
// a few times. When it compared the services with each other, a message took a quarter of a minute.
func TestIntegrationManyServicesDoNotHoldUpIngest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	cfg := w.pool.Config()
	cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = "force_generic_plan"
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	w.pool = pool
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macB, "192.0.2.50"))
	for n := range 10 {
		w.deliver(t, i, w.mdns(w.at(1).Add(time.Duration(n)*time.Second), macB, "192.0.2.50", manyServices(400*n, 400, "h.local.")...))
	}
	start := time.Now()
	for n := range 3 {
		w.deliver(t, i, w.mdns(w.at(10+2*float64(n)), macB, "192.0.2.50", aRecord("h.local.", "192.0.2.50")))
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("three messages took %s", took)
	}
}

// Anybody can say goodbye in the name of somebody else's service.
func TestIntegrationOnlyTheDeviceItselfSaysGoodbye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.50"))
	printer := func(at time.Time) *envelopev1.Envelope {
		return w.mdns(at, macA, "192.0.2.10", srv(631, 4500), txt("Laser"), host("192.0.2.10"))
	}
	w.deliver(t, i, printer(w.at(1)))
	const there = `SELECT port AS a FROM passive_services WHERE protocol = 'mdns'`
	w.want(t, "the service", there, "631")
	for n, from := range []string{"192.0.2.50", "192.0.2.10"} { // it can write any sender into its packets
		w.deliver(t, i, w.mdns(w.at(float64(2+n)), macB, from, srv(631, 0)))
		w.want(t, "the service after somebody else's goodbye from "+from, there, "631")
	}
	// A goodbye that comes right after the announcement doesn't hide it either.
	w.exec(t, `DELETE FROM public.passive_services WHERE org_id = 'acme'`)
	w.deliver(t, i, printer(w.at(5)), w.mdns(w.at(5).Add(time.Second), macB, "192.0.2.50", srv(631, 0)))
	w.want(t, "the service that's announced at the same time", there, "631")
	w.deliver(t, i, w.mdns(w.at(6), macA, "192.0.2.10", srv(631, 0)))
	w.want(t, "the service after its own goodbye", there)

	// UPnP's goodbyes have no address at all.
	usn := "uuid:00000000-0000-0000-0000-000000000001::upnp:rootdevice"
	upnp := func(at time.Time, mac, ip string, sub envelopev1.SsdpNotifySubtype) *envelopev1.Envelope {
		return w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, mac, ip, func(p *envelopev1.PassiveEvent) {
			e := &envelopev1.SsdpEvent{Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY, NotifySubtype: sub.Enum(), Usn: &usn, NotificationType: proto.String("upnp:rootdevice")}
			if sub == envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE {
				e.Location, e.MaxAgeSeconds = proto.String("http://192.0.2.10:80/desc.xml"), proto.Uint32(1800)
			}
			p.Event = &envelopev1.PassiveEvent_Ssdp{Ssdp: e}
		})
	}
	const upnpThere = `SELECT count(*) AS a FROM passive_services WHERE protocol = 'upnp'`
	w.deliver(t, i, upnp(w.at(7), macA, "192.0.2.10", envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE))
	w.deliver(t, i, upnp(w.at(8), macB, "192.0.2.10", envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE))
	w.want(t, "UPnP after somebody else's goodbye", upnpThere, "1")
	w.deliver(t, i, upnp(w.at(9), macA, "192.0.2.10", envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE))
	w.want(t, "UPnP after its own", upnpThere, "0")
}

// The history is kept for years, so a device can't write into it as often as it likes.
func TestIntegrationHistoryOfServicesHasALimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macB, "192.0.2.50"))
	// Most of what it may have in a day is there already.
	w.exec(t, `INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
		SELECT 'acme', device_id, 'mdns', 'tcp', 80, 'before ' || n, 'lan', '192.0.2.50', '', '{}', 'east', $1, $1, $1, 'goodbye' FROM device_macs, generate_series(1, $3::integer) n WHERE mac = $2::text::macaddr`,
		w.at(0.5), macB, maxEnded-150)
	for n := range 3 {
		at := w.at(1).Add(time.Duration(10*n) * time.Second)
		w.deliver(t, i, w.mdns(at, macB, "192.0.2.50", append(manyServices(0, 100, "h.local."), aRecord("h.local.", "192.0.2.50"))...))
		var gone []*envelopev1.MdnsRecord
		for _, r := range manyServices(0, 100, "h.local.") {
			r.TtlSeconds = 0
			gone = append(gone, r)
		}
		w.deliver(t, i, w.mdns(at.Add(5*time.Second), macB, "192.0.2.50", gone...))
		w.want(t, "the services that are left", `SELECT count(*) AS a FROM public.passive_services WHERE org_id = 'acme'`, "0")
	}
	w.want(t, "the history", `SELECT count(*) AS a FROM passive_service_history`, fmt.Sprint(maxEnded))
}

// Undoing a merge brings back what a device had announced before, unless it has taken that back since. The history has a
// limit, so it isn't what that goes by.
func TestIntegrationWhatEndsWhileMergedIsRemembered(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.50"))
	services := append(manyServices(0, 2, "h.local."), aRecord("h.local.", "192.0.2.50"))
	w.deliver(t, i, w.mdns(w.at(1), macB, "192.0.2.50", services...))
	// Somebody has merged it with another one, so there's a record. For another service there's none.
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'sam', 'sam', 'admin', '$argon2id$x') ON CONFLICT DO NOTHING`)
	w.exec(t, `INSERT INTO device_decisions (org_id, decision_id, kind, device_id, other_device_id, had, past, said, decided_by, decided_at, record)
		SELECT 'acme', 'merge', 'merge', b.device_id, a.device_id, '{}', '{}', '{}', 'sam', $1, jsonb_build_object('Version', 1, 'Announced', (SELECT jsonb_agg(to_jsonb(s)) FROM (SELECT * FROM passive_services ORDER BY instance LIMIT 1) s))
		FROM device_macs a, device_macs b WHERE a.mac = $2::text::macaddr AND b.mac = $3::text::macaddr`, w.at(2), macA, macB)
	w.exec(t, `INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
		SELECT 'acme', device_id, 'mdns', 'tcp', 80, 'before ' || n, 'lan', '192.0.2.50', '', '{}', 'east', $1, $1, $1, 'goodbye' FROM device_macs, generate_series(1, $3::integer) n WHERE mac = $2::text::macaddr`,
		w.at(0.5), macB, maxEnded)
	gone := manyServices(0, 2, "h.local.")
	for _, r := range gone {
		r.TtlSeconds = 0
	}
	w.deliver(t, i, w.mdns(w.at(3), macB, "192.0.2.50", gone...))
	w.want(t, "the services that are left", `SELECT count(*) AS a FROM passive_services`, "0")
	w.want(t, "the history", `SELECT count(*) AS a FROM passive_service_history`, fmt.Sprint(maxEnded))
	w.want(t, "what an undo won't bring back", `SELECT count(*) AS a, min(host(ip)) AS b FROM ended_announcements e WHERE EXISTS (SELECT 1 FROM device_decisions d WHERE d.record -> 'Announced' -> 0 ->> 'instance' = e.instance)`, "1 192.0.2.50")
	w.want(t, "what no record has", `SELECT count(*) AS a FROM ended_announcements`, "1")
}

// A device can't name another one, or have an address given to it that a third one has.
func TestIntegrationNobodySpeaksForAnother(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	const discover, request, ack = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK
	hello := func(name string) func(*envelopev1.DhcpEvent) {
		return func(d *envelopev1.DhcpEvent) {
			d.Hostname, d.VendorClass, d.ParameterRequestList = proto.String(name), proto.String("class of "+name), []uint32{1, 3}
		}
	}
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.50", macC+" 192.0.2.12"))
	w.deliver(t, i, w.dhcp(w.at(1), request, macA, hello("laptop")))
	from := func(mac string, env *envelopev1.Envelope) *envelopev1.Envelope {
		env.GetPassive().Source.Mac = hw(mac)
		return env
	}
	w.deliver(t, i, from(macB, w.dhcp(w.at(2), request, macA, hello("evil"))))
	names := `SELECT source AS a, name AS b FROM device_names JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '` + macA + `' ORDER BY 1`
	w.want(t, "the name that DHCP gave it", names, "dhcp laptop")
	w.want(t, "what it says that it is", `SELECT vendor_class AS a FROM dhcp_clients`, "class of laptop")

	// The sender's address in a packet is the sender's word, too.
	w.deliver(t, i, w.mdns(w.at(3), macB, "192.0.2.10", aRecord("evil.local.", "192.0.2.10")))
	w.want(t, "the names after mDNS from its address", names, "dhcp laptop")
	w.deliver(t, i, w.mdns(w.at(4), macA, "192.0.2.10", aRecord("laptop.local.", "192.0.2.10")))
	w.want(t, "the names after its own mDNS", names, "dhcp laptop", "mdns laptop.local")

	holders := `SELECT host(ip) AS a, mac AS b, contested AS c FROM bindings WHERE closed_at IS NULL ORDER BY ip`
	before := w.query(t, holders)
	give := func(at time.Time, mac, ip string) *envelopev1.Envelope {
		return from(macB, w.dhcp(at, ack, mac, func(d *envelopev1.DhcpEvent) { d.YourIp = addr(ip) }))
	}
	w.deliver(t, i, give(w.at(5), macC, "192.0.2.10"))
	w.want(t, "who has the addresses after somebody gave one away", holders, before...)
	w.deliver(t, i, give(w.at(6), macC, "192.0.2.77"))
	w.want(t, "and after it gave away a free one", holders, append(before, "192.0.2.77 "+macC+" false")...)

	// A new client behind a repeater has no other way to be known.
	const behind = "00:00:5e:00:53:77"
	w.deliver(t, i, from(macB, w.dhcp(w.at(10), discover, behind, hello("tablet"))))
	w.deliver(t, i, from(macB, w.dhcp(w.at(16), discover, behind, hello("tablet"))))
	w.want(t, "the name of a client behind a repeater", `SELECT name AS a FROM device_names JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+behind+`'`, "tablet")
}

// A client's message names the server that it means, and the client that it's from. Both can be made up.
func TestIntegrationMadeUpDHCPIsLimited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{DHCPSightings: 1})
	w.deliver(t, i, w.sweep(w.at(0), macB+" 192.0.2.50"))
	w.deliver(t, i, w.dhcp(w.at(1), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK, macA, func(d *envelopev1.DhcpEvent) { d.YourIp = addr("192.0.2.10") }))
	for n := range 100 {
		env := w.dhcp(w.at(2).Add(time.Duration(n)*time.Second), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, fmt.Sprintf("00:00:5e:00:53:%02x", 0x80+n), func(d *envelopev1.DhcpEvent) {
			d.ServerIp = addr(fmt.Sprintf("203.0.113.%d", n+1))
		})
		env.GetPassive().Source.Mac = hw(macB)
		w.deliver(t, i, env)
	}
	const alerts = `SELECT count(*) AS a FROM events WHERE type = 'dhcp.rogue_server'`
	const refused = `SELECT refused AS a, last_refused_at = '%s' AS b FROM dhcp_segments`
	w.want(t, "the alerts about servers", alerts, fmt.Sprint(maxServersFrom))
	w.want(t, "what there was no room for", fmt.Sprintf(refused, w.at(2).Add(99*time.Second).Format(time.RFC3339)), fmt.Sprint(100-maxServersFrom, " true"))
	w.want(t, "the clients that wait", `SELECT count(*) AS a FROM dhcp_askers`, fmt.Sprint(maxPassedOn))
	// So there's room for one that's really there, and answers itself.
	rogue := func(minute float64, mac, ip string) *envelopev1.Envelope {
		env := w.dhcp(w.at(minute), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_OFFER, macC, func(d *envelopev1.DhcpEvent) { d.ServerIp = addr(ip) })
		env.GetPassive().Source = &envelopev1.PacketSource{Mac: hw(mac), Ip: addr(ip)}
		return env
	}
	w.deliver(t, i, rogue(10, "00:00:5e:00:53:66", "192.0.2.66"))
	w.want(t, "the alerts once there's a real one", alerts, fmt.Sprint(maxServersFrom+1))
	if d := w.lastEvent(t, "dhcp.rogue_server").GetDhcpRogueServer(); ipOf(d.GetServerIp()).String() != "192.0.2.66" {
		t.Errorf("the last alert is about %v", d)
	}
	// Whoever makes up senders as well can still use up the room, but there's an end to it.
	for n := range maxServers + 10 {
		w.deliver(t, i, rogue(20, fmt.Sprintf("00:00:5e:00:53:%02x", 0xa0+n), fmt.Sprintf("198.51.100.%d", 1+n)))
	}
	w.want(t, "the alerts about servers and senders that are made up", alerts, fmt.Sprint(maxServers-1)) // and the first one, which belongs there
	// The next day, there's room again. And after a while, nobody needs to know any more.
	w.deliver(t, i, rogue(60*25, macB, "203.0.113.200"))
	w.want(t, "the alerts a day later", alerts, fmt.Sprint(maxServers))
	for _, after := range []time.Duration{roguesKept - time.Hour, roguesKept + time.Hour} {
		if err := i.tidy(t.Context(), "acme", w.at(20).Add(after)); err != nil {
			t.Fatal(err)
		}
		w.want(t, "whether that's forgotten after "+after.String(), `SELECT refused = 0 AND last_refused_at IS NULL AS a FROM dhcp_segments`, strconv.FormatBool(after > roguesKept))
	}
}

// There's only room for so many new devices on an interface. A device that makes them up without
// changing its own MAC doesn't use that up.
func TestIntegrationMadeUpDevicesAreFew(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.sweep(w.at(0), macB+" 192.0.2.50", macA+" 192.0.2.10"))
	made := func(n int) string { return fmt.Sprintf("00:00:5e:00:54:%02x", n) }
	from := func(env *envelopev1.Envelope) *envelopev1.Envelope {
		env.GetPassive().Source.Mac = hw(macB)
		return env
	}
	for n := range 24 {
		at := w.at(1).Add(time.Duration(n) * time.Second)
		w.deliver(t, i, from(w.dhcp(at, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK, made(n), func(d *envelopev1.DhcpEvent) { d.YourIp = addr(fmt.Sprintf("192.0.2.%d", 100+n)) })))
		w.deliver(t, i, from(w.dhcp(at, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, made(100+n), nil)))
		w.deliver(t, i, w.passive(at, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, macB, "", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{TtlSeconds: 120, System: &envelopev1.LldpSystem{
				ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: hw(made(200 + n))},
				PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("1")},
			}}}
		}))
	}
	for n := range 24 { // they ask again
		w.deliver(t, i, from(w.dhcp(w.at(7).Add(time.Duration(n)*time.Second), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, made(100+n), nil)))
	}
	w.want(t, "the devices that it made up", `SELECT count(*) AS a FROM device_macs WHERE mac::text LIKE '00:00:5e:00:54:%'`, fmt.Sprint(maxPassedOn+1))

	// A client that asks by itself is there as soon as a server answers.
	const client = "00:00:5e:00:53:66"
	w.deliver(t, i, w.dhcp(w.at(20), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, client, nil))
	w.deliver(t, i, w.dhcp(w.at(20.1), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK, client, func(d *envelopev1.DhcpEvent) { d.YourIp = addr("192.0.2.66") }))
	w.want(t, "a client that got an address", `SELECT host(ip) AS a FROM bindings WHERE mac = '`+client+`'`, "192.0.2.66")
}

// Two hosts on one address are noticed within minutes. After that, a device that keeps claiming it doesn't
// make ingest remember each time.
func TestIntegrationADisputeDoesNotGrowWithoutEnd(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	if err := i.syncCoverage(t.Context(), "acme", w.at(-1)); err != nil {
		t.Fatal(err)
	}
	w.deliver(t, i, w.arp(w.at(0), macA, "192.0.2.10"))
	w.deliver(t, i, w.arp(w.at(0).Add(2*time.Second), macB, "192.0.2.10"))
	w.deliver(t, i, w.arp(w.at(5).Add(4*time.Second), macA, "192.0.2.10"))
	w.want(t, "the alerts", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
	const minutes = 60
	for n := range minutes {
		var envs []*envelopev1.Envelope
		for k := range 30 {
			mac := macB
			if k%2 == 0 {
				mac = macA
			}
			envs = append(envs, w.arp(w.at(float64(n)+6).Add(time.Duration(2*k)*time.Second), mac, "192.0.2.10"))
		}
		w.deliver(t, i, envs...)
	}
	seen := w.query(t, `SELECT count(*) AS a FROM sightings`)
	var n int
	if _, err := fmt.Sscan(seen[0], &n); err != nil || n > 2*(minutes/5+2) || n < minutes/5 {
		t.Errorf("%d sightings in an hour, %v", n, err)
	}
	w.want(t, "when the devices were last seen", `SELECT count(*) AS a FROM devices WHERE last_seen >= '`+w.at(minutes+5).Format(time.RFC3339)+`'`, "2")
	w.want(t, "the alerts in the end", `SELECT count(*) AS a FROM events WHERE type = 'device.ip_conflict'`, "1")
	w.want(t, "who has it", `SELECT contested AS a, count(*) AS b FROM bindings WHERE closed_at IS NULL GROUP BY 1`, "true 1")
}

// A device can call itself something else with every packet. Not each of those is an event.
func TestIntegrationRenamesAreLimited(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.arp(w.at(0), macB, "192.0.2.50"))
	for n := range 60 {
		w.deliver(t, i, w.mdns(w.at(1).Add(time.Duration(n)*10*time.Second), macB, "192.0.2.50", aRecord(fmt.Sprintf("n%d.local.", n), "192.0.2.50")))
	}
	var events int
	if _, err := fmt.Sscan(w.query(t, `SELECT count(*) AS a FROM events WHERE type = 'device.hostname_changed'`)[0], &events); err != nil || events == 0 || events > 2*namesEach {
		t.Errorf("%d events about new names within ten minutes, %v", events, err)
	}
	w.deliver(t, i, w.arp(w.at(130), macB, "192.0.2.50"), w.mdns(w.at(130), macB, "192.0.2.50", aRecord("final.local.", "192.0.2.50")))
	w.want(t, "its name two hours later", `SELECT name AS a FROM device_names`, "final.local")
}
