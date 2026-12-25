//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	heldNow = `SELECT mac AS a, host(ip) AS b FROM bindings WHERE closed_at IS NULL ORDER BY mac, ip`
	speaks  = `SELECT mac AS a, target AS b, addresses AS c FROM responders WHERE kind = 'proxy_arp'`
)

// answersFor are a machine's replies to a sweep for some addresses.
func answersFor(mac string, from, to int) (pairs []string) {
	for n := from; n <= to; n++ {
		pairs = append(pairs, fmt.Sprintf("%s 192.0.2.%d", mac, n))
	}
	return pairs
}

// sweeps has the eye sweep the office every half an hour, and hear others all the time, and the clock say what
// that means.
func (w *world) sweeps(t *testing.T, i *Ingest, from, to int, pairs ...string) {
	t.Helper()
	for minute := from; minute <= to; minute += 30 {
		var list []*envelopev1.Envelope
		for n := range 3 {
			list = append(list, w.arp(w.at(float64(minute+10*n)), macA, "192.0.2.10"))
		}
		w.one(t, i, append(list, w.sweep(w.at(float64(minute)), append([]string{macA + " 192.0.2.10"}, pairs...)...))...)
		if err := i.noticeQuiet(t.Context(), "acme", w.at(float64(minute+29))); err != nil {
			t.Fatal(err)
		}
	}
}

// A machine that answers ARP for others has an address too. It says so itself, now and then, and then it keeps
// it for as long as it answers for it. What it only answers for is somebody else's.
func TestIntegrationAProxyKeepsItsOwnAddress(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	proxy := append(answersFor(macR, 100, 120), macR+" 192.0.2.1")
	w.sweeps(t, i, 0, 0, proxy...)
	w.want(t, "who answers for others", speaks, macR+" office 22")
	w.want(t, "who has an address before it has said anything", heldNow, macA+" 192.0.2.10")
	w.one(t, i, w.arp(w.at(25), macR, "192.0.2.1"))
	for hour := range 5 {
		w.sweeps(t, i, 30+hour*60, 60+hour*60, proxy...)
		w.want(t, fmt.Sprintf("who has an address %d hours later", hour+1), heldNow, macR+" 192.0.2.1", macA+" 192.0.2.10")
	}
	w.want(t, "how often it had to get it back", `SELECT count(*) AS a FROM bindings WHERE mac = '`+macR+`'`, "1")
	w.want(t, "what people heard of it", `SELECT count(*) AS a FROM events e JOIN device_macs m USING (device_id) WHERE m.mac = '`+macR+`' AND type <> 'device.new'`, "0")

	// It's switched off, and then nobody has its address any more, like anybody else's.
	w.sweeps(t, i, 360, 450)
	w.want(t, "who has an address after it's gone", heldNow, macA+" 192.0.2.10")
	w.want(t, "which devices are there", `SELECT m.mac AS a, status AS b FROM devices JOIN device_macs m USING (device_id) ORDER BY 1`, macR+" stale", macA+" active")
}

// A machine that has all of its many addresses itself looks just the same. It loses nothing that it speaks from.
func TestIntegrationAServerWithManyAddressesIsNoProxy(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	own := answersFor(macR, 100, 120)
	w.sweeps(t, i, 0, 0, own...)
	w.one(t, i, w.arp(w.at(25), macR, "192.0.2.100"), w.arp(w.at(26), macR, "192.0.2.107"), w.arp(w.at(27), macR, "192.0.2.111"))
	w.sweeps(t, i, 30, 300, own...)
	w.want(t, "which addresses it has", heldNow, macR+" 192.0.2.100", macR+" 192.0.2.107", macR+" 192.0.2.111", macA+" 192.0.2.10")
}

// Before somebody is known to answer for others, its answers are believed. That's put right soon, and doesn't
// count as its own word.
func TestIntegrationAProxyGivesBackWhatIsNotIts(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	few, many := answersFor(macR, 100, 109), answersFor(macR, 100, 120)
	w.sweeps(t, i, 0, 30, few...)
	w.want(t, "who has an address before anybody knows", heldNow, slices.Concat(few, []string{macA + " 192.0.2.10"})...)
	w.sweeps(t, i, 60, 180, many...)
	w.want(t, "who has an address once it's known", heldNow, macA+" 192.0.2.10")
}

// Another eye finds that somebody answers at some of these addresses, and can't say who. That isn't the word of the one
// that answers for others, so it doesn't get to keep them.
func TestIntegrationAProxyKeepsNothingBySomebodyElsesSweep(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'far', 'hq', 'lan', 'west', 'routed', '192.0.2.0/24', '192.0.2.1')`)
	few, many := answersFor(macR, 100, 109), answersFor(macR, 100, 120)
	w.sweeps(t, i, 0, 30, few...)
	w.one(t, i, w.arp(w.at(50), macR, "192.0.2.100"), w.arp(w.at(50), macR, "192.0.2.101")) // before anybody knows about it
	w.sweeps(t, i, 60, 60, many...)
	for hour := range 3 {
		env := w.answers(w.at(float64(62+60*hour)), "192.0.2.100", "192.0.2.101")
		env.Producer.ProducerId = "west"
		env.GetSnapshot().GetHeader().Target = rangeTarget("far", "192.0.2.0/24")
		w.one(t, i, env)
		w.sweeps(t, i, 90+60*hour, 120+60*hour, many...)
	}
	w.want(t, "whose replies count for an address", `SELECT mac AS a, host(ip) AS b FROM bindings WHERE closed_at IS NULL AND last_bound > (SELECT max(since) FROM responders) + interval '1 minute' ORDER BY 1, 2`,
		macA+" 192.0.2.10")
}

// Only another sweep of the same range can show that somebody has stopped answering for others. If the range is
// gone or somewhere else, or if nobody sweeps it any more, there's none.
func TestIntegrationAProxyOfARangeThatIsGone(t *testing.T) {
	t.Parallel()
	for name, gone := range map[string]string{
		"deleted": `DELETE FROM ranges WHERE range_id = 'office'`,
		"moved":   `UPDATE ranges SET address_space_id = 'lab' WHERE range_id = 'office'`,
		"unswept": `UPDATE ranges SET sweep_every = NULL WHERE range_id = 'office'`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorldBeside(t)
			i := w.ingest(t, Config{})
			w.sweeps(t, i, 0, 0, answersFor(macR, 100, 120)...)
			w.want(t, "who answers for others", speaks, macR+" office 21")
			w.exec(t, gone)
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'new', 'hq', 'lan', 'west', 'attached', '192.0.2.0/25', 'vlan30')`)
			env := w.sweep(w.at(30), macR+" 192.0.2.1")
			env.Producer.ProducerId = "west"
			h := env.GetSnapshot().GetHeader()
			h.Target = rangeTarget("new", "192.0.2.0/25")
			h.Target.GetRange().InterfaceName = proto.String("vlan30")
			w.one(t, i, env)
			w.want(t, "who has the address", `SELECT mac AS a FROM bindings WHERE closed_at IS NULL AND ip = '192.0.2.1'`, macR)
			if err := i.tidy(t.Context(), "acme", w.at(40)); err != nil {
				t.Fatal(err)
			}
			w.want(t, "who answers for others by now", speaks)
		})
	}
}
