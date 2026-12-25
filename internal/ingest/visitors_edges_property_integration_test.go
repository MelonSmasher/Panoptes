//go:build integration

package ingest

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// TestIntegrationPropertyVisitorEdges uses shorter stories than PropertyVisitors.
// Vary the order around a decision, a deadline or a poll. Never infer which
// network a card visited from the resulting bindings.
func TestIntegrationPropertyVisitorEdges(t *testing.T) {
	first, rounds := number(t, seedOffset, 1), number(t, seedRounds, 6)
	for seed := first; seed < first+rounds; seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 73))
			switch seed % 3 {
			case 1:
				cardsApart(t, r)
			case 2:
				visitorAlertsOverTime(t, r)
			default:
				guestCache(t, r)
			}
		})
	}
}

const visitDay = 24 * 60

func absentGuests(t *testing.T, w *world, i *Ingest, at float64) {
	t.Helper()
	if err := i.expireDevices(t.Context(), "acme", w.at(at)); err != nil {
		t.Fatal(err)
	}
}

// The first card leaves and is hidden. Two other cards join it. The
// office visit belongs to the whole device. Part it on a different
// boundary from the last merge, including when a mark is corrected.
func cardsApart(t *testing.T, r *rand.Rand) {
	w := newWorld(t)
	w.start = w.start.Add(-2 * 24 * time.Hour)
	i := w.ingest(t, Config{})
	w.guests(t, i)
	w.mark(t, "guests", "203.0.113.0/24", "{50}", w.at(-10))
	cards := []string{macA, macB, macC}
	r.Shuffle(len(cards), func(a, b int) { cards[a], cards[b] = cards[b], cards[a] })
	a, b, c := cards[0], cards[1], cards[2]
	w.one(t, i, w.sweepGuests(w.at(0), a+" 203.0.113.20"))
	w.one(t, i, w.guestsSwept(45)...)
	at := float64(visitDay + 10 + r.IntN(240))
	absentGuests(t, w, i, at)
	id := func(mac string) identity.DeviceID {
		var found string
		if err := w.pool.QueryRow(t.Context(), "SELECT device_id FROM device_macs WHERE mac=$1::text::macaddr", mac).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return identity.DeviceID(found)
	}
	check := func(mac string, guest, hidden bool) {
		t.Helper()
		got := w.query(t, "SELECT visitor_since IS NOT NULL AS a,status='retired' AS b FROM devices WHERE device_id=$1", id(mac))
		if !slices.Equal(got, []string{fmt.Sprint(guest, " ", hidden)}) {
			t.Fatalf("%s visitor and hidden: %v, want %t %t", mac, got, guest, hidden)
		}
	}
	check(a, true, true)
	w.one(t, i, w.sweepGuests(w.at(at+1), b+" 203.0.113.21", c+" 203.0.113.22"))
	t.Logf("hidden %s, first merge %s into %s", a, c, b)
	w.mergesDevices(t, i, "first", id(b), id(c), w.at(at+2))
	lead, other := a, b
	if r.IntN(2) == 0 {
		lead, other = b, a
	}
	t.Logf("merge %s into %s", other, lead)
	undo := w.mergesDevices(t, i, "second", id(lead), id(other), w.at(at+3), r.IntN(2) == 0)
	visit := cards[1+r.IntN(2)]
	t.Logf("office on %s", visit)
	w.one(t, i, w.arp(w.at(at+4), visit, "192.0.2.23"))
	check(a, false, false)
	takeBack := r.IntN(2) == 0
	off := cards[1+r.IntN(2)]
	t.Logf("undo last merge %t, split %s", takeBack, off)
	if takeBack {
		undo(w.at(at + 5))
		check(a, false, false)
	}
	before := r.IntN(2) == 0
	remove := func(m float64) {
		w.exec(t, "UPDATE visitor_networks SET removed_at=$1", w.at(m))
		w.review(t, i, m+1)
	}
	t.Logf("remove mark before split %t", before)
	if before {
		remove(at + 6)
	}
	parent := id(off)
	err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		st, err := i.engine.LoadDevices(ctx, tx, "acme", parent)
		if err != nil {
			return err
		}
		_, ch, err := i.engine.Split(st, parent, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: identity.MustParseMAC(off)}}}, w.at(at+8))
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	})
	if err != nil {
		t.Fatal(err)
	}
	if id(c) == id(b) || id(off) == parent || (id(a) == parent) == takeBack {
		t.Fatal("wrong cards after split")
	}
	if !before {
		remove(at + 9)
	}
	w.mark(t, "again", "203.0.113.0/24", "{50}", w.at(at+11))
	w.review(t, i, at+12)
	for _, mac := range cards {
		check(mac, false, false)
	}
}

// Compare exactly what the unrelated office device would have said in
// the absence of a mark. The guest can have a mundane alert, or one that
// deserves attention, before or after the first review.
func visitorAlertsOverTime(t *testing.T, r *rand.Rand) {
	ignored := []string{"new_device", "device_gone", "ip_changed", "hostname_changed", "mac_moved", "vlan_changed", "new_on_port"}
	trigger := ignored[r.IntN(len(ignored))]
	delay := float64(15 + r.IntN(80))
	before := r.IntN(2) == 0
	age := float64(r.IntN(25)*visitDay + r.IntN(visitDay))
	t.Logf("ignored trigger %s, protective alert before mark %t, age %.0fm", trigger, before, age)
	start := time.Now().UTC().Truncate(time.Minute).Add(-3 * 24 * time.Hour)
	var want []string
	for _, marked := range []bool{false, true} {
		w := newWorld(t)
		w.start = start
		i := w.ingest(t, Config{})
		w.guests(t, i)
		alert := func(mac, trigger string, m float64) {
			w.exec(t, `INSERT INTO alerts(org_id,alert_id,type,created_at,content)
 SELECT 'acme',$1,'alert',$2,json_build_object('event',json_build_object('trigger',$3::text,'device',json_build_object('id',device_id)))
 FROM device_macs WHERE mac=$4::text::macaddr`, trigger, w.at(m), trigger, mac)
		}
		if before {
			w.one(t, i, on("vlan50", w.arp(w.at(-age-1), macB, "203.0.113.21")))
			alert(macB, "ip_conflict", -age)
		}
		if marked && !before {
			w.mark(t, "g", "203.0.113.0/24", "{50}", w.at(-10))
		}
		w.one(t, i, w.sweepGuests(w.at(0), macA+" 203.0.113.20", macB+" 203.0.113.21"), w.arp(w.at(0), macC, "192.0.2.30"))
		if before {
			if marked {
				w.mark(t, "g", "203.0.113.0/24", "{50}", w.at(1))
			}
		}
		w.review(t, i, 2)
		cutoff := w.at(2)
		if !before {
			cutoff = w.at(-1)
		}
		alert(macA, trigger, 3)
		created := -age
		if !before {
			created = delay
			alert(macB, "ip_conflict", created)
		}
		w.review(t, i, delay+1)
		w.one(t, i, w.arp(w.at(delay+2), macC, "192.0.2.31"))
		w.one(t, i, w.guestsSwept(delay+10)...)
		absentGuests(t, w, i, visitDay+5)
		events := w.query(t, `SELECT type AS a,occurred_at AS b FROM events JOIN device_macs USING(org_id,device_id)
 WHERE mac=$1::text::macaddr AND NOT baseline ORDER BY 2,1`, macC)
		if !marked {
			want = events
			continue
		}
		if len(want) == 0 || !slices.Equal(events, want) {
			t.Fatalf("office events %v, without marks %v", events, want)
		}
		if got := w.query(t, `SELECT type AS a FROM events JOIN device_macs USING(org_id,device_id)
 WHERE mac=$1::text::macaddr AND NOT baseline AND occurred_at>$2`, macA, cutoff); len(got) > 0 {
			t.Fatalf("loud visitor: %v", got)
		}
		w.want(t, "one ordinary alert and one protective alert", `SELECT m.mac AS a,d.alerted_until IS NOT NULL AS b,d.status='retired' AS c
 FROM devices d JOIN device_macs m USING(org_id,device_id) WHERE m.mac IN ('`+macA+`','`+macB+`') ORDER BY 1`, macA+" false true", macB+" true false")
		until := created + 30*visitDay
		for _, delta := range []float64{-1, 1} {
			w.review(t, i, until+delta)
			got := w.query(t, "SELECT alerted_until=$1 AS a FROM devices WHERE alerted_until IS NOT NULL", w.at(until))
			if delta < 0 && !slices.Equal(got, []string{"true"}) || delta > 0 && len(got) > 0 {
				t.Fatalf("deadline %v at %.0f: %v", w.at(until), delta, got)
			}
		}
	}
}

// A router still lists a card that answered an eye and then left. Another
// card stays. The stale listing is neither an answer nor a fresh arrival.
// Once the router drops it, a new listing at a new address is evidence.
func guestCache(t *testing.T, r *rand.Rand) {
	w, n := newWorld(t), newLAN()
	w.start = w.start.Add(-2 * 24 * time.Hour)
	box := n.add("router-1", 1)
	a, b := macA, macB
	if r.IntN(2) == 0 {
		a, b = b, a
	}
	ip := fmt.Sprintf("203.0.113.%d", 30+r.IntN(80))
	box.serves = "203.0.113.254"
	n.registerAt(t, w, w.at(-100), "router-1")
	now := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return now }})
	w.guests(t, i)
	w.mark(t, "guests", "203.0.113.0/24", "{50}", w.at(-20))
	// Start with an empty poll so the first listing has a known lower bound.
	w.one(t, i, n.read(t, w, w.at(-10), "router-1")...)
	box.cache = map[string]string{ip: a, "203.0.113.21": b}
	here := b + " 203.0.113.21"
	w.one(t, i, w.sweepGuests(w.at(0), a+" "+ip, here))
	now = w.at(4)
	w.one(t, i, n.read(t, w, w.at(3), "router-1")...)
	poll := func(m float64) {
		now = w.at(m + 1)
		w.one(t, i, only(n.read(t, w, w.at(m), "router-1"), cache)...)
	}
	const held = `SELECT host(ip) AS a FROM bindings WHERE mac=$1::text::macaddr AND closed_at IS NULL`
	expect := func(mac string, ips ...string) {
		t.Helper()
		if got := w.query(t, held, mac); !slices.Equal(got, ips) {
			t.Fatalf("%s has %v, want %v", mac, got, ips)
		}
	}
	expect(a, ip)
	if got := w.query(t, `SELECT last_observed>last_confirmed_alive AS a FROM bindings WHERE mac=$1::text::macaddr AND closed_at IS NULL`, a); !slices.Equal(got, []string{"true"}) {
		t.Fatalf("router should observe the address without confirming life: %v", got)
	}
	t.Logf("%s leaves %s in the cache, %s stays", a, ip, b)
	for m := 30.0; m <= 240; m += 30 {
		offset := float64(1 + r.IntN(6))
		if r.IntN(2) == 0 {
			offset = -offset
			poll(m + offset)
		}
		now = w.at(m + 1)
		w.one(t, i, w.sweepGuests(w.at(m), here))
		if offset > 0 {
			poll(m + offset)
		}
		if err := i.noticeQuiet(t.Context(), "acme", now); err != nil {
			t.Fatal(err)
		}
	}
	expect(a)
	expect(b, "203.0.113.21")
	later := float64(2*visitDay + r.IntN(180))
	now = w.at(later)
	w.one(t, i, w.sweepGuests(w.at(later), here))
	poll(later + 1)
	absentGuests(t, w, i, later+2)
	expect(a)
	got := w.query(t, `SELECT status AS a,visitor_since IS NOT NULL AS b FROM devices JOIN device_macs USING(org_id,device_id) WHERE mac=$1::text::macaddr`, a)
	if !slices.Equal(got, []string{"retired true"}) {
		t.Fatalf("departed card %v", got)
	}
	delete(box.cache, ip)
	poll(later + 10)
	box.cache["203.0.113.200"] = a
	poll(later + 20)
	expect(a, "203.0.113.200")
	if got := w.query(t, `SELECT type AS a FROM events JOIN device_macs USING(org_id,device_id) WHERE mac=$1::text::macaddr AND NOT baseline`, a); len(got) > 0 {
		t.Fatalf("loud return from cache: %v", got)
	}
}
