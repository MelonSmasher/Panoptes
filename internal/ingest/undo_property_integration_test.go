//go:build integration

package ingest

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// said is what one host announces, as the hosts themselves know it.
type said struct {
	ips    []string // where it was announced, since it began
	hidden bool     // another one's announcement has taken the place of it, because the two are one
	saved  []int    // the merges whose records have it
}

// speaker is one host, whatever it's merged with.
type speaker struct {
	mac, ip string
	id      identity.DeviceID
	used    map[string]int // the addresses that it has had, and the step in which it had them last
	says    map[string]*said
	with    []*speaker // all that are one with it, and itself
	// old is what it doesn't announce any more, and what an undo can bring back all the same: see the property.
	old map[string][]string
}

// merging is a merge that somebody can undo.
type merging struct {
	n           int
	stays, goes *speaker // the two that the decision names
	parts       []*speaker
	undo        func(now time.Time)
}

// Property: whatever the parts of merged devices announce and take back, wherever they are by then, and in whatever order
// they're merged and taken apart: once one is by itself again, it has what it announces, and nothing else. There are two
// exceptions, because of two that are one there's only one announcement of the same thing:
//
//   - What it has begun to announce while it was merged is missing, if another one's then took the place of it.
//   - If it then announced it at another address, another one's took the place of that, and nobody answers there any more, the
//     older one from the record comes back until it runs out.
func TestIntegrationPropertyAnnouncementsAfterAnUndo(t *testing.T) {
	t.Parallel()
	first, rounds := number(t, seedOffset, 1), number(t, seedRounds, 6)
	for s := first; s < first+rounds; s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			announcements(t, s)
		})
	}
}

func announcements(t *testing.T, seed uint64) {
	r := rand.New(rand.NewPCG(seed, 77))
	w := newWorld(t)
	i := w.ingest(t, Config{})
	usns := []string{"uuid:1", "uuid:2"}
	ips := []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13", "192.0.2.14", "192.0.2.15", "192.0.2.16"}
	var hosts []*speaker
	for k, mac := range []string{macA, macB, macC, "00:00:5e:00:53:77"} {
		hosts = append(hosts, &speaker{mac: mac, ip: ips[k]})
	}
	hosts = append(hosts, &speaker{ip: "198.51.100.20"}) // nobody knows its MAC address, so it doesn't move
	for _, h := range hosts {
		h.used, h.says, h.with, h.old = map[string]int{h.ip: 0}, map[string]*said{}, []*speaker{h}, map[string][]string{}
	}
	var log []string
	fail := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("%s\n%s", fmt.Sprintf(format, args...), strings.Join(log, "\n"))
	}
	name := func(h *speaker) string { return string(rune('A' + slices.Index(hosts, h))) }
	minute, step := 0.0, 0
	see := func() {
		var pairs []string
		for _, h := range hosts {
			if h.mac != "" {
				pairs = append(pairs, h.mac+" "+h.ip)
			}
		}
		w.deliver(t, i, w.sweep(w.at(minute), pairs...), w.answers(w.at(minute), hosts[4].ip))
	}
	see()
	for _, h := range hosts {
		sql, arg := `SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr`, h.mac
		if h.mac == "" {
			sql, arg = `SELECT device_id FROM bindings WHERE ip = $1::text::inet AND closed_at IS NULL`, h.ip
		}
		if err := w.pool.QueryRow(t.Context(), sql, arg).Scan((*string)(&h.id)); err != nil {
			t.Fatalf("%s isn't there: %v", name(h), err)
		}
	}
	// rows is what the table has for the device that a host is a part of.
	rows := func(h *speaker) map[string]string {
		out := map[string]string{}
		for _, l := range w.query(t, `SELECT instance AS a, host(ip) AS b FROM passive_services WHERE device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE old_device_id = $1), $1)`, string(h.id)) {
			usn, ip, _ := strings.Cut(l, " ")
			out[usn] = ip
		}
		return out
	}
	// owner returns whose announcement of the group's is in the table.
	owner := func(h *speaker, usn, ip string) *speaker {
		for _, o := range h.with {
			if s := o.says[usn]; s != nil && !s.hidden && s.ips[len(s.ips)-1] == ip {
				return o
			}
		}
		for _, o := range h.with {
			if s := o.says[usn]; s != nil && slices.Contains(s.ips, ip) {
				return o
			}
		}
		return nil
	}
	// check compares all groups with the table.
	check := func(when string) {
		t.Helper()
		done := map[*speaker]bool{}
		for _, h := range hosts {
			if done[h] {
				continue
			}
			has := rows(h)
			for _, o := range h.with {
				done[o] = true
				for usn, s := range o.says {
					if !s.hidden && has[usn] != s.ips[len(s.ips)-1] {
						fail("%s, %s's announcement of %s at %s isn't there: %v", when, name(o), usn, s.ips[len(s.ips)-1], has)
					}
				}
			}
			for usn, ip := range has {
				if owner(h, usn, ip) == nil {
					fail("%s, %s's device has %s at %s, which nobody announces any more", when, name(h), usn, ip)
				}
			}
		}
	}
	var merged []*merging
	pick := func() *speaker { return hosts[r.IntN(len(hosts))] }
	forever := func() { w.exec(t, `UPDATE passive_services SET expires_at = NULL`) }
	count := 0
	for step = 1; step <= 45; step++ {
		minute += 12
		see()
		at := w.at(minute + 5)
		h, usn := pick(), usns[r.IntN(2)]
		switch n := r.IntN(100); {
		case n < 32: // it announces something
			log = append(log, fmt.Sprintf("%d: %s announces %s at %s", step, name(h), usn, h.ip))
			if h.mac != "" {
				w.deliver(t, i, w.ssdp(at, h.mac, h.ip, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, usn, "http://"+h.ip+":80/x.xml"))
			} else { // no eye hears it, because it's in another network, so this is as if one had
				w.exec(t, `INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
					VALUES ('acme', coalesce((SELECT new_device_id FROM device_aliases WHERE old_device_id = $1), $1), 'upnp', 'udp', 1900, $2, 'lan', $3::text::inet, '', 'east', $4, $4)
					ON CONFLICT (org_id, device_id, protocol, port, transport, instance) DO UPDATE SET ip = EXCLUDED.ip, last_seen = EXCLUDED.last_seen`, string(h.id), usn, h.ip, at)
			}
			forever()
			if h.says[usn] == nil {
				h.says[usn] = &said{}
			}
			delete(h.old, usn)
			h.says[usn].ips, h.says[usn].hidden = append(h.says[usn].ips, h.ip), false
			for _, o := range h.with {
				if o != h && o.says[usn] != nil {
					o.says[usn].hidden = true
				}
			}
		case n < 46: // it says goodbye
			if h.mac == "" {
				continue
			}
			log = append(log, fmt.Sprintf("%d: %s says goodbye to %s from %s", step, name(h), usn, h.ip))
			w.deliver(t, i, w.ssdp(at, h.mac, h.ip, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE, usn, ""))
			delete(h.says, usn)
		case n < 54: // nobody answers for it at an address any more
			ip := h.ip
			if s := h.says[usn]; s != nil {
				ip = s.ips[len(s.ips)-1]
			}
			log = append(log, fmt.Sprintf("%d: nobody answers for %s at %s", step, usn, ip))
			if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				ips := []netip.Addr{netip.MustParseAddr(ip)}
				x := ending{heard: heard{org: "acme", space: "lan"}, protocol: "upnp", instance: usn, reason: "unanswered", at: at, ips: ips}
				if err := (&evidence{}).endRecorded(ctx, tx, x); err != nil {
					return err
				}
				return x.apply(ctx, tx)
			}); err != nil {
				t.Fatal(err)
			}
			for _, o := range hosts {
				if s := o.says[usn]; s != nil && s.ips[len(s.ips)-1] == ip {
					if s.hidden && len(s.saved) > 0 {
						o.old[usn] = slices.DeleteFunc(slices.Clone(s.ips), func(x string) bool { return x == ip })
					}
					delete(o.says, usn)
				}
			}
		case n < 68: // it gets another address
			ip := ips[r.IntN(len(ips))]
			if h.mac == "" || slices.ContainsFunc(hosts, func(o *speaker) bool {
				last, had := o.used[ip]
				// Two that are one and use the same address can't be told apart. That's known, and the page says so.
				return o.ip == ip || had && (slices.Contains(h.with, o) && o != h || o != h && step-last < 4)
			}) {
				continue
			}
			log = append(log, fmt.Sprintf("%d: %s moves from %s to %s", step, name(h), h.ip, ip))
			h.used[h.ip], h.ip = step, ip
		case n < 85: // somebody merges it with another one
			o := pick()
			if slices.Contains(h.with, o) {
				continue
			}
			one, two := h.with[0], o.with[0]
			if one.mac == "" {
				one, two = two, one
			}
			// If both have had an address, only the last one of them still has it.
			count++
			m := &merging{n: count, stays: one, goes: two, parts: two.with}
			for _, side := range []*speaker{one, two} {
				for usn, ip := range rows(side) {
					if x := owner(side, usn, ip); x != nil {
						x.says[usn].saved = append(x.says[usn].saved, m.n)
					}
				}
			}
			log = append(log, fmt.Sprintf("%d: %s is merged into %s (%d)", step, name(two), name(one), m.n))
			m.undo = w.mergesDevices(t, i, fmt.Sprint(m.n), one.id, two.id, at)
			all := slices.Concat(one.with, two.with)
			for _, x := range all {
				x.with = all
			}
			has := rows(one)
			for _, usn := range usns {
				var shown *speaker
				if ip := has[usn]; ip != "" {
					// The newer one of the two that were shown stays.
					for _, x := range all {
						if s := x.says[usn]; s != nil && !s.hidden && s.ips[len(s.ips)-1] == ip {
							shown = x
						}
					}
					if shown == nil {
						fail("after merging, %s at %s is nobody's", usn, ip)
					}
				}
				for _, x := range all {
					if s := x.says[usn]; s != nil {
						s.hidden = x != shown
					}
				}
			}
			merged = append(merged, m)
		default: // somebody undoes a merge, if none of the two has been merged since
			var can []*merging
			for k, m := range merged {
				if !slices.ContainsFunc(merged[k+1:], func(n *merging) bool {
					return n.stays == m.stays || n.goes == m.goes || n.stays == m.goes || n.goes == m.stays
				}) {
					can = append(can, m)
				}
			}
			if len(can) == 0 {
				continue
			}
			m := can[r.IntN(len(can))]
			log = append(log, fmt.Sprintf("%d: merge %d is undone", step, m.n))
			m.undo(at)
			merged = slices.DeleteFunc(merged, func(o *merging) bool { return o == m })
			rest := slices.DeleteFunc(slices.Clone(m.stays.with), func(x *speaker) bool { return slices.Contains(m.parts, x) })
			for _, group := range [][]*speaker{rest, m.parts} {
				for _, x := range group {
					x.with = group
				}
				has := rows(group[0])
				for _, usn := range usns {
					ip := has[usn]
					x := owner(group[0], usn, ip)
					for _, o := range group {
						if x == nil && ip != "" && slices.Contains(o.old[usn], ip) {
							x, o.says[usn] = o, &said{ips: []string{ip}}
						}
					}
					if ip != "" && x == nil {
						fail("after undoing %d, %s's device has %s at %s, which nobody announces any more", m.n, name(group[0]), usn, ip)
					}
					for _, o := range group {
						s := o.says[usn]
						if s == nil {
							continue
						}
						if x == nil && (!s.hidden || slices.Contains(s.saved, m.n)) {
							fail("after undoing %d, %s's announcement of %s at %v is lost", m.n, name(o), usn, s.ips)
						}
						s.hidden = o != x
						if o == x {
							s.ips = append(s.ips, ip) // an older one can have come back
						}
					}
				}
			}
			for _, x := range hosts {
				for _, s := range x.says {
					s.saved = slices.DeleteFunc(s.saved, func(n int) bool { return n == m.n })
				}
			}
			// One that's by itself again has nothing that stands in the way of its own.
			for _, x := range slices.Concat(rest, m.parts) {
				if len(x.with) == 1 {
					maps.DeleteFunc(x.says, func(_ string, s *said) bool { return s.hidden }) // see the property
				}
			}
		}
		check(fmt.Sprintf("after step %d", step))
	}
}
