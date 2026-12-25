package identity_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// disown takes back what an eye reported since a minute. The devices that turned up since then are
// those first announced after it.
func (l *lab) disown(eye string, since int) (identity.Disowned, *identity.Changes) {
	l.Helper()
	o := identity.Disowning{Reporters: []string{eye}, Since: at(since)}
	var ids []identity.DeviceID
	for _, d := range l.store.AllDevices() {
		ids = append(ids, d.ID)
		if !d.FirstSeen.Before(at(since)) {
			o.Devices = append(o.Devices, d.ID)
		}
	}
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", ids...)
	if err != nil {
		l.Fatalf("LoadDevices: %v", err)
	}
	out, ch, err := l.eng.Disown(st, o, at(5000))
	if err != nil {
		l.Fatalf("Disown: %v", err)
	}
	l.commit(ch)
	return out, ch
}

// Rule: when nobody is left to look, a binding ends with a reason of its own, and so does the
// device's being active.
func TestApplyUnwatched(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	b := l.holder(ip1)
	ch := l.absence(100, identity.Absence{
		Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: at(90), Unwatched: true}},
		Stale:  []identity.Staleness{{Device: b.Device, At: at(90), Unwatched: []string{"eye1"}}},
	})
	l.want("reason", ch.Bindings[0].CloseReason, identity.CloseUnwatched)
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventStale, Device: b.Device, At: at(90), LastSeen: at(0), Unwatched: []string{"eye1"},
	}})

	// Somebody looks again.
	ch = l.apply(arp(200, ip1, macA, by("eye2")))
	l.want("events when it's seen again", types(ch.Events), "returned")
	l.want("holder", l.holder(ip1).MAC, mac(macA))
	l.apply(arp(80, ip1, macB, receivedAt(210)))
	l.want("a sighting from before the end changes nothing", l.holder(ip1).MAC, mac(macA))
}

// Rule: what only a stolen eye ever reported is retired. What anybody else saw stays, and so does
// what a person has edited.
func TestDisown(t *testing.T) {
	t.Parallel()
	thief := by("east")
	l := newLab(t)
	l.apply(arp(0, ip1, macA, thief)) // before it was stolen
	l.apply(arp(100, ip2, macB, thief), arp(100, ip3, phone, thief), arp(101, "192.0.2.4", phone2, thief))
	l.apply(arp(110, ip3, phone)) // eye1 sees that one too
	l.apply(answer(120, "192.0.2.5", noSource(), thief))
	edited := l.device(phone2)
	edited.Curated = true
	l.store.PutDevice(edited)
	// And so does what a person has decided about.
	l.apply(arp(102, "192.0.2.7", "00:00:5e:00:53:71", thief), arp(102, "192.0.2.8", "00:00:5e:00:53:72", thief))
	merged := l.device("00:00:5e:00:53:71").ID
	if _, err := l.merge(l.device("00:00:5e:00:53:72").ID, merged, 121); err != nil {
		t.Fatal(err)
	}
	madeUp, provisional := l.device(macB).ID, l.provisional("192.0.2.5").ID

	out, ch := l.disown("east", 50)
	slices.Sort(out.Retired)
	want := []identity.DeviceID{madeUp, provisional}
	slices.Sort(want)
	l.want("retired", out.Retired, want)
	slices.Sort(out.Kept)
	kept := []identity.DeviceID{edited.ID, merged}
	slices.Sort(kept)
	l.want("kept", out.Kept, kept)
	l.want("events", types(ch.Events), "retired retired")
	l.nobody("the one that was made up", ip2)
	l.nobody("the one without a MAC", "192.0.2.5")
	for ip, hw := range map[string]string{ip1: macA, ip3: phone, "192.0.2.4": phone2} {
		l.want("holder of "+ip, l.holder(ip).MAC, mac(hw))
		l.want("status of "+hw, l.device(hw).Status, identity.StatusActive)
	}

	// An answer names no MAC, so it doesn't vouch for a made-up one.
	l.apply(arp(130, "192.0.2.6", macC2, thief), answer(131, "192.0.2.6"))
	out, _ = l.disown("east", 50)
	l.want("a made-up MAC at an address that answers", out.Retired, []identity.DeviceID{l.device(macC2).ID})

	// Doing it again finds nothing more.
	out, ch = l.disown("east", 50)
	l.want("the second time", []any{len(out.Retired), ch.Empty()}, []any{0, true})

	// If it's real after all, whoever sees it next brings it back.
	l.apply(arp(6000, ip2, macB, receivedAt(6000)))
	l.want("seen by another eye", []any{l.device(macB).ID, l.device(macB).Status}, []any{madeUp, identity.StatusActive})
}

// Rule: a device that stays loses what only the eye said about it: addresses, names, and being in
// an address space.
func TestDisownWhatWasSaidAboutOthers(t *testing.T) {
	t.Parallel()
	thief := by("east")
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(30, ip1, macA), arp(60, ip1, macA))
	l.names(named(identity.NameNetBIOS, 5, macA, "server"))
	l.apply(arp(40, ip2, macA, thief), arp(20, ip1, macA, thief, inSpace("s2")), arp(50, ip1, macA, thief, inSpace("s2")))
	false1, false2 := named(identity.NameDHCP, 45, macA, "gotcha"), looked(41, ip2, "gotcha.example")
	false1.Reporter, false2.Reporter = "east", "east"
	l.names(false1)
	l.lookups(false2)
	l.want("before", []any{l.device(macA).PrimaryName().Name, len(l.device(macA).Conflicts)}, []any{"gotcha", 1})

	out, ch := l.disown("east", 10)
	l.want("retired", out.Retired, []identity.DeviceID(nil))
	l.want("events", types(ch.Events), "")
	l.nobody("a made-up address", ip2)
	l.want("its own", l.holder(ip1).MAC, mac(macA))
	d := l.device(macA)
	l.want("name", d.PrimaryName().Name, "server")
	l.want("reverse DNS name", rdns(d), "")
	l.want("conflicts", d.Conflicts, []identity.Conflict(nil))
	l.want("address spaces", len(d.MACs[0].Presence), 1)
}

// Property: whatever a stolen eye says, and whatever order it all arrives in, taking it back never
// touches a device that another eye saw, or an address that another eye saw it at. And nothing that
// it made up is left.
func TestPropertyDisown(t *testing.T) {
	t.Parallel()
	retired, stayed := 0, 0
	for seed := range seeds(t, 300) {
		r := rand.New(rand.NewPCG(seed, 11))
		w, err := schedule{hold: 30 * 60e9}.world()
		if err != nil {
			t.Fatal(err)
		}
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d fails; to run it alone: %s=%d %s=1\n%s", seed, seedOffset, seed, seedRounds, fmt.Sprintf(format, args...))
		}
		const stolen = 100
		others, theirs := map[string]bool{}, map[string]bool{}
		type at2 struct{ ip, mac string }
		seenAt := map[at2]int{} // when another eye last saw a host at an address
		disputed := map[identity.AddrKey]bool{}
		var items []item
		for range 3 + r.IntN(14) {
			eye, minute := pick(r, "east", "east", "west", "south"), r.IntN(300)
			ip, hw := pick(r, ip1, ip2, ip3), pick(r, macA, macB, macC2, phone, phone2)
			o := arp(minute, ip, hw, by(eye), receivedAt(990))
			if r.IntN(6) == 0 {
				o = answer(minute, ip, by(eye), receivedAt(990), noSource())
			} else if eye == "east" && minute >= stolen {
				theirs[hw] = true
			} else {
				others[hw], seenAt[at2{ip, hw}] = true, max(minute, seenAt[at2{ip, hw}])
			}
			items = append(items, item{obs: &o})
		}
		for len(items) > 0 {
			n := 1 + r.IntN(min(4, len(items)))
			w.now = w.now.Add(10 * 60e9)
			ch, err := w.apply(items[:n])
			if err != nil {
				fail("%v", err)
			}
			for _, d := range ch.Disputes {
				disputed[d.Addr] = true
			}
			items = items[n:]
		}
		held := map[identity.AddrKey]identity.Binding{}
		for _, b := range w.store.AllBindings() {
			if b.Open() {
				held[b.Addr] = b
			}
		}
		o := identity.Disowning{Reporters: []string{"east"}, Since: at(stolen)}
		var ids []identity.DeviceID
		for _, d := range w.store.AllDevices() {
			if ids = append(ids, d.ID); !d.FirstSeen.Before(o.Since) {
				o.Devices = append(o.Devices, d.ID)
			}
		}
		st, err := w.eng.LoadDevices(context.Background(), w.store, "org1", ids...)
		if err != nil {
			fail("%v", err)
		}
		out, ch, err := w.eng.Disown(st, o, w.now)
		if err != nil {
			fail("%v", err)
		}
		if err := w.commit(ch); err != nil {
			fail("%v", err)
		}
		retired += len(out.Retired)
		for _, d := range w.store.AllDevices() {
			if d.Kind != identity.KindMAC {
				continue
			}
			hw := d.MACs[0].MAC.String()
			switch gone := d.Status == identity.StatusRetired; {
			case gone && others[hw]:
				fail("%s was retired, but somebody else saw it", hw)
			case !gone && theirs[hw] && !others[hw]:
				fail("%s was made up, but it's still %s", hw, d.Status)
			case !gone:
				stayed++
			}
		}
		for k, b := range held {
			if disputed[k] {
				continue // nothing is kept of what an eye said in vain, so the address is free until it says so again
			}
			minute, seen := seenAt[at2{k.IP.String(), b.MAC.String()}]
			if _, still := w.store.Holder(k); !still && seen && !at(minute).Before(b.OpenedAt) {
				fail("%s lost %s, but somebody else saw it there", b.MAC, k.IP)
			}
		}
	}
	if os.Getenv(seedRounds) == "" && (retired == 0 || stayed == 0) {
		t.Errorf("%d devices were retired, and %d stayed", retired, stayed)
	}
}
