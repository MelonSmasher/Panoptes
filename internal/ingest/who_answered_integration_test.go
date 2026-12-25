//go:build integration

package ingest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// noticedBy has the days as how long ago they were, and the hosts as the last numbers of their addresses.
func noticedBy(table, who, where string) string {
	return `SELECT ` + who + ` AS a, how AS b, host(net) AS c, (now() AT TIME ZONE 'UTC')::date - day AS d,
		(SELECT string_agg(n::text, ',' ORDER BY n) FROM generate_series(0, 255) n WHERE get_bit(hosts, n) = 1) AS e FROM ` + table + ` WHERE ` + where + ` ORDER BY 1, 2, net, day`
}

// byHand makes a router's entry for an address one that somebody has made by hand.
func byHand(envs []*envelopev1.Envelope, ip string) []*envelopev1.Envelope {
	for _, env := range envs {
		for _, row := range env.GetSnapshot().GetSnmpNeighbors().GetEntries() {
			if ipOf(row.GetIp()).String() == ip {
				row.Type = envelopev1.RouterNeighborType_ROUTER_NEIGHBOR_TYPE_STATIC.Enum()
			}
		}
	}
	return envs
}

// Who answered which eye, and how, is there for each day, apart from what others noticed.
func TestIntegrationWhoAnsweredWhichEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{ProxyARPAddresses: 8})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	hour := func(h float64) time.Time { return w.at(60 * h) }
	west := from("west", w.sweep(hour(4), macB+" 192.0.2.11"))
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office-west', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth0')`)
	west.GetSnapshot().GetHeader().Target = rangeTarget("office-west", "192.0.2.0/24")
	list := []*envelopev1.Envelope{
		w.sweep(hour(1), macA+" 192.0.2.10", macB+" 192.0.2.255"), w.sweep(hour(9), macC+" 192.0.2.0"), w.arp(hour(2), macC, "192.0.2.12"),
		w.sweep(hour(23.999), macA+" 192.0.2.13"), // it's answered on the next day
		w.sweep(hour(26), append(answersFor(macR, 30, 32), macA+" 192.0.2.10")...), west, w.answers(hour(5), "198.51.100.10"),
	}
	want := []string{
		"east arp_sweep 192.0.2.0 3 0,10,13,255", "east arp_sweep 192.0.2.0 2 10,30,31,32", "east heard 192.0.2.0 3 12", "east ip_sweep 198.51.100.0 3 10", "west arp_sweep 192.0.2.0 3 11",
	}
	w.deliver(t, i, list...)
	w.want(t, "who answered", noticedBy("eye_answers", "eye_id", "true"), want...)

	before := w.query(t, `SELECT xmin::text || xmax::text AS a FROM public.eye_answers WHERE org_id = 'acme' ORDER BY eye_id, how, day`)
	w.deliver(t, i, w.sweep(hour(3), macA+" 192.0.2.10"), list[1])
	w.want(t, "who answered, told twice", noticedBy("eye_answers", "eye_id", "true"), want...)
	if after := w.query(t, `SELECT xmin::text || xmax::text AS a FROM public.eye_answers WHERE org_id = 'acme' ORDER BY eye_id, how, day`); strings.Join(before, " ") != strings.Join(after, " ") {
		t.Error("the rows were written, though nobody new had answered")
	}

	// Whoever answers for many is told apart.
	w.deliver(t, i, w.sweep(hour(50), answersFor(macR, 30, 40)...))
	w.want(t, "who was spoken for", noticedBy("eye_answers", "eye_id", "how = 'spoken_for'"), "east spoken_for 192.0.2.0 1 30,31,32,33,34,35,36,37,38,39,40")
	if err := i.tidy(t.Context(), "acme", hour(24*401.5)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "whose days are kept", `SELECT count(DISTINCT day) AS a FROM eye_answers`, "2")
}

// It's written down which hours' answers are there, and what tells one network from another with the same addresses.
func TestIntegrationWhichNetworkItWas(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	hour := func(h float64) time.Time { return w.at(60 * h) }
	many := func(from int) (pairs []string) {
		for n := range 40 {
			pairs = append(pairs, fmt.Sprintf("%s 192.0.2.%d", someMAC(from+n), 10+n))
		}
		return append(pairs, "00:00:5e:00:01:07 192.0.2.1")
	}
	gateway := func(mac string) {
		w.exec(t, `INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, said_at) VALUES ('acme', 'east', 'vlan30', '192.0.2.1', $1::text::macaddr, now())
			ON CONFLICT (org_id, eye_id, interface, ip) DO UPDATE SET next_mac = EXCLUDED.mac, next_since = now()`, mac)
	}
	gateway(macR)
	w.deliver(t, i, w.sweep(hour(1), many(0)...))
	w.deliver(t, i, w.sweep(hour(25), many(1)...)) // one has left, and one is new
	gateway(macC)
	w.exec(t, `UPDATE ranges SET interface = 'vlan31' WHERE range_id = 'office'`)
	w.deliver(t, i, w.sweep(hour(49), many(100)...))
	w.want(t, "where the eye was", `SELECT gateways AS a, places AS b, cardinality(sample) AS c, named = hours AS d FROM range_days ORDER BY day`,
		`["`+macR+`"] ["hq/vlan30"] 40 true`, `["`+macR+`"] ["hq/vlan30"] 40 true`, `["`+macC+`"] ["hq/vlan31"] 40 true`)
	w.want(t, "how many of a day's sample are in the one before", `SELECT cardinality(ARRAY(SELECT unnest(a.sample) INTERSECT SELECT unnest(b.sample))) >= 38 AS a,
		cardinality(ARRAY(SELECT unnest(b.sample) INTERSECT SELECT unnest(c.sample))) AS b
		FROM range_days a JOIN range_days b ON b.day = a.day + 1 JOIN range_days c ON c.day = b.day + 1`, "true 0")

	// With more than 64 hosts, sample caps at 64.
	var hundred []string
	for n := range 100 {
		hundred = append(hundred, fmt.Sprintf("%s 192.0.2.%d", someMAC(200+n), 10+n))
	}
	w.deliver(t, i, w.sweep(hour(50), hundred...))
	w.want(t, "sample caps at 64", `SELECT cardinality(sample) AS a FROM range_days ORDER BY day DESC LIMIT 1`, "64")

	// Two sweeps with the same devices, in parts and in any order, come to the same sample.
	one := w.query(t, `SELECT sample AS a FROM range_days ORDER BY day LIMIT 1`)
	w.exec(t, `DELETE FROM range_days`)
	w.deliver(t, i, w.sweep(hour(3), many(0)[20:]...))
	w.deliver(t, i, w.sweep(hour(2), many(0)[:20]...))
	w.want(t, "the sample of two halves", `SELECT sample AS a FROM range_days`, one...)
}

// Each router's entries are there for each day, with those that somebody made by hand apart. One that was read and
// knows nobody has no row, but its hours are there.
func TestIntegrationWhomEachRouterKnew(t *testing.T) {
	t.Parallel()
	w, n, i := behindARouter(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	r := n.boxes["router-1"]
	r.cache["198.51.100.10"], r.cache["198.51.100.11"] = farA, farB
	w.one(t, i, byHand(n.read(t, w, w.at(60), "router-1"), "198.51.100.11")...)
	delete(r.cache, "198.51.100.10")
	w.one(t, i, byHand(only(n.read(t, w, w.at(120), "router-1"), cache), "198.51.100.11")...)
	clear(r.cache)
	w.one(t, i, only(n.read(t, w, w.at(25*60), "router-1"), cache)...)
	knew := noticedBy("router_answers", "infrastructure_device_id", "how <> 'own'")
	w.want(t, "whom it knew", knew, "router-1 entered 198.51.100.0 3 1,11", "router-1 entered 198.51.100.0 2 1", "router-1 learned 198.51.100.0 3 10") // its own is an entry too
	w.want(t, "that it has an address itself", `SELECT get_bit(hosts, 1) AS a FROM router_answers WHERE how = 'own' AND net = '198.51.100.0/24'`, "1")
	w.want(t, "when it was read", hoursOf(`SELECT hoursOf(hours) AS a, named = hours AS b FROM router_days ORDER BY day`), "1,2 true", "1 true")
	w.want(t, "whose the entry is", `SELECT host(ip) AS a, entered_mac AS b, entered_on = listed_on AS c FROM address_signs WHERE entered_on IS NOT NULL AND ip <> '198.51.100.1'`, "198.51.100.11 "+farB+" true")
}

// Others go on asking for a server that isn't there any more. Whoever asks for everything says nothing by that.
func TestIntegrationWhoStillAsksForAnAddress(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -5)
	ask := func(day float64, mac, from, target string) *envelopev1.Envelope {
		env := w.arp(w.at(24*60*day), mac, from)
		env.GetPassive().GetArp().TargetIp = addr(target)
		return env
	}
	reply := ask(1, macC, "192.0.2.12", "192.0.2.50")
	reply.GetPassive().GetArp().Operation = envelopev1.ArpOperation_ARP_OPERATION_REPLY
	w.exec(t, `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since) VALUES ('acme', 'west', 'eth0', '192.0.2.9', 24, true, false, now())`)
	w.deliver(t, i,
		ask(1, macA, "192.0.2.10", "192.0.2.50"), ask(2.1, macA, "192.0.2.10", "192.0.2.50"), ask(1.5, macB, "192.0.2.11", "192.0.2.50"), reply,
		ask(1, macB, "0.0.0.0", "192.0.2.51"), ask(1, macB, "192.0.2.11", "192.0.2.11"), ask(1, macB, "192.0.2.11", "203.0.113.5"), ask(1, macB, "192.0.2.11", "198.51.100.5"), // that's another network
		ask(1, macC, "192.0.2.9", "192.0.2.52")) // an eye
	asked := `SELECT host(ip) AS a, mac AS b, (now() AT TIME ZONE 'UTC')::date - asked_on AS c FROM address_askers ORDER BY ip, mac`
	w.want(t, "who asked", asked, "192.0.2.50 "+macA+" 3", "192.0.2.50 "+macB+" 4")

	var scan []*envelopev1.Envelope
	for n := range 60 {
		scan = append(scan, ask(2+float64(n)/1e4, someMAC(0), "192.0.2.77", fmt.Sprintf("192.0.2.%d", 100+n)))
	}
	w.deliver(t, i, scan[:15]...)
	w.deliver(t, i, scan[15:]...)
	w.want(t, "how much is kept of a scan", `SELECT count(*) AS a FROM address_askers WHERE mac = '`+someMAC(0)+`'`, "21")

	var crowd []*envelopev1.Envelope
	for n := range 12 {
		crowd = append(crowd, ask(3, someMAC(10+n), fmt.Sprintf("192.0.2.%d", 200+n), "192.0.2.50"))
	}
	w.deliver(t, i, crowd[:4]...)
	w.want(t, "who's kept if there's room for one of the old", `SELECT count(*) AS a, bool_or(mac = '`+macA+`') AS b, bool_or(mac = '`+macB+`') AS c FROM address_askers WHERE ip = '192.0.2.50'`, "5 true false")
	w.deliver(t, i, crowd[4:]...)
	kept := `SELECT mac AS a, xmin AS b FROM public.address_askers WHERE org_id = 'acme' AND ip = '192.0.2.50' ORDER BY mac`
	before := w.query(t, kept)
	w.deliver(t, i, crowd...)
	if after := w.query(t, kept); len(after) != 5 || strings.Join(before, " ") != strings.Join(after, " ") {
		t.Errorf("the ones that are kept were %v and are %v, though they've all asked on the same day", before, after)
	}
}

// What DHCP says about addresses counts, whoever it's for.
func TestIntegrationWhatDHCPSaysAboutAddresses(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -4)
	at := func(day float64) time.Time { return w.at(24 * 60 * day) }
	const (
		request = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST
		decline = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DECLINE
		ack     = envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK
	)
	w.deliver(t, i,
		w.dhcp(at(1), request, macA, func(d *envelopev1.DhcpEvent) { d.RequestedIp = addr("192.0.2.180") }),
		w.dhcp(at(2), request, macB, func(d *envelopev1.DhcpEvent) { d.ClientIp = addr("192.0.2.181") }),
		w.dhcp(at(2), decline, macB, func(d *envelopev1.DhcpEvent) { d.RequestedIp = addr("192.0.2.182") }),
		w.dhcp(at(1), ack, macC, func(d *envelopev1.DhcpEvent) {
			d.YourIp, d.RouterIps = addr("198.51.100.183"), [][]byte{addr("198.51.100.1"), addr("192.0.2.1")} // for a relay
		}),
		w.dhcp(at(3), ack, macC, func(d *envelopev1.DhcpEvent) { d.RouterIps = [][]byte{addr("192.0.2.1"), addr("0.0.0.0")} }))
	w.want(t, "which addresses DHCP was about", `SELECT host(ip) AS a, today - dhcp_on AS b FROM address_signs, (SELECT (now() AT TIME ZONE 'UTC')::date AS today) t WHERE dhcp_on IS NOT NULL ORDER BY ip`,
		"192.0.2.180 3", "192.0.2.181 2", "198.51.100.183 3")
	w.want(t, "what a client found taken", `SELECT dhcp_on AS a, seen_on IS NOT NULL AS b FROM address_signs WHERE ip = '192.0.2.182'`, "- true")
	gateways := `SELECT eye_id AS a, interface AS b, host(ip) AS c, (now() AT TIME ZONE 'UTC')::date - named_on AS d FROM dhcp_gateways ORDER BY ip`
	w.want(t, "the routers that it named", gateways, "east vlan30 192.0.2.1 1", "east vlan30 198.51.100.1 3")

	w.deliver(t, i, w.dhcp(at(2), ack, macC, func(d *envelopev1.DhcpEvent) {
		for n := range 50 {
			d.RouterIps = append(d.RouterIps, addr(fmt.Sprintf("203.0.113.%d", n)))
		}
	}))
	w.want(t, "how many somebody can make up", `SELECT count(*) AS a FROM dhcp_gateways`, "20")
}

// An update begins with what's still known, and doesn't say that it's everything.
func TestIntegrationWhoAnsweredBeforeTheUpdate(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), newLAN()
	r := n.add("router-1", 1)
	r.serves, r.cache = "198.51.100.1", map[string]string{"198.51.100.10": farA}
	n.register(t, w, "router-1")
	i := w.ingest(t, Config{})
	w.start = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -3)
	w.one(t, i, append(n.read(t, w, w.at(0), "router-1"), w.sweep(w.at(5), macA+" 192.0.2.10", macB+" 192.0.2.11"), w.sweep(w.at(25*60), macA+" 192.0.2.10"), w.arp(w.at(26*60), macB, "192.0.2.11"),
		w.answers(w.at(70), "198.51.100.10", "198.51.100.12"))...)
	delete(r.cache, "198.51.100.10")
	w.one(t, i, only(n.read(t, w, w.at(26*60), "router-1"), cache)...)

	eyes, routers := noticedBy("eye_answers", "eye_id", "true"), noticedBy("router_answers", "infrastructure_device_id", "how = 'learned'")
	before := [][]string{w.query(t, eyes), w.query(t, routers)}
	w.exec(t, `DELETE FROM eye_answers`)
	w.exec(t, `DELETE FROM router_answers`)
	files, err := filepath.Glob("../db/migrations/*_ingest_who_answered.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration: %v, %v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(raw), "-- +goose Down")
	if _, err := d.Owner(t).Exec(t.Context(), up[strings.Index(up, "INSERT INTO eye_answers"):]); err != nil {
		t.Fatal(err)
	}
	if len(before[0]) != 4 || len(before[1]) != 1 {
		t.Errorf("there's too little to compare: %v", before)
	}
	w.want(t, "who answered, after an update", eyes, before[0]...)
	w.want(t, "whom the router knew, after an update", routers, before[1]...)
}
