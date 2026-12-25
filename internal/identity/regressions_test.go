package identity_test

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// regression is a schedule that once went wrong, in the smallest form that did.
type regression struct {
	name string
	// steps lists what happens. Evidence that's listed again is delivered again.
	steps []any
	hold  time.Duration
	// router says that ip2 is one of a polled router's own addresses.
	router bool
	// history is what the bindings at ip1 come to.
	history string
}

type (
	batch  []item
	silent string           // nobody answers at this address any more
	split  identity.SpaceID // a user splits macA off in this address space
)

func sighting(o identity.Observation) item { return item{obs: &o} }

func calls(n identity.NameObservation) item { return item{name: &n} }

func fullCycle(started int) item {
	w := sweepOf(started)
	return item{sweep: &w}
}

func (g regression) schedule() schedule {
	s := schedule{hold: g.hold, router: g.router}
	if s.hold == 0 {
		s.hold = 24 * time.Hour
	}
	known := map[item]int{}
	for _, x := range g.steps {
		var st step
		switch x := x.(type) {
		case silent:
			st.absent = string(x)
		case split:
			st.split, st.space = macA, identity.SpaceID(x)
		case batch:
			for _, it := range x {
				i, again := known[it]
				if !again {
					i = len(s.items)
					known[it], s.items = i, append(s.items, it)
					st.deliver = append(st.deliver, i)
				} else {
					st.again = append(st.again, i)
				}
			}
		}
		s.steps = append(s.steps, st)
	}
	return s
}

// Each of these changed an inventory by delivering something a second time, or made it
// depend on which other rows happened to be loaded. run applies every batch twice, and
// compares with an inventory that got everything once.
func TestRegressions(t *testing.T) {
	t.Parallel()
	var (
		wide, narrow = every(2 * time.Hour), every(5 * time.Minute)
		late         = receivedAt(990)

		name202    = calls(named(identity.NameMDNS, 202, ip1, "alpha"))
		answer142  = sighting(answer(142, ip1, late))
		answer67   = sighting(answer(67, ip2, noSource(), late))
		answer214  = sighting(answer(214, ip1, late))
		answer253  = sighting(answer(253, ip1, noSource(), late))
		answer277  = sighting(answer(277, ip1, wide, late))
		answer296  = sighting(answer(296, ip1, wide, noSource(), late))
		answer96   = sighting(answer(96, ip1, late))
		answer227  = sighting(answer(227, ip1, noSource(), late))
		answer171  = sighting(answer(171, ip2, wide, late))
		cycle150   = fullCycle(150)
		alphaEarly = calls(named(identity.NameNetBIOS, 141, macA, "alpha"))
	)
	for _, g := range []regression{
		// A sighting that was too old to take a vacated address was taken for a current one the
		// second time, because by then the old provisional device had come back.
		{
			name: "an old MAC takes the address from a provisional device that came back",
			steps: []any{
				batch{sighting(answer(262, ip1, noSource(), late))}, silent(ip1),
				batch{sighting(arp(314, ip1, macA, late)), sighting(answer(344, ip1, noSource(), late))},
			},
			history: "ip[262-322] 0a[314-314] ip[344-]",
		},
		{
			name: "the same after waiting for a cycle",
			steps: []any{
				batch{sighting(answer(221, ip1, late))}, batch{fullCycle(1000)}, silent(ip1),
				batch{sighting(arp(260, ip1, phone, late)), sighting(answer(284, ip1, late))},
			},
			history: "ip[221-281] 01[260-260] ip[284-]",
		},
		// A device's last closed binding was loaded without its neighbours, and its end was then
		// worked out from what little was there.
		{
			name: "a past binding's end moves when its neighbours aren't loaded",
			steps: []any{
				batch{sighting(arp(22, ip1, macB, late)), sighting(arp(9, ip1, macA, narrow, late))},
				batch{sighting(arp(138, ip1, macA, late)), sighting(arp(3, ip1, phone, narrow, late))},
				batch{sighting(arp(156, ip1, phone, late)), sighting(arp(136, ip1, vrrp, late))},
			},
			history: "01[3-9] 0a[9-22] 0b[22-136] 07[136-138] 0a[138-156] 01[156-]",
		},
		{
			name: "the same through a device seen at another address",
			steps: []any{
				batch{sighting(arp(87, ip1, macA, narrow, late)), sighting(arp(188, ip1, vrrp, narrow, late))},
				batch{sighting(arp(40, ip1, macB, narrow, late)), sighting(arp(12, ip1, phone, narrow, late))},
				batch{sighting(arp(194, ip2, phone, narrow, late)), sighting(arp(173, ip1, macB, narrow, late))},
			},
			history: "01[12-40] 0b[40-87] 0a[87-173] 0b[173-188] 07[188-]",
		},
		{
			name: "a past binding's end depends on whether a retired claim is loaded",
			hold: 5 * time.Minute,
			steps: []any{
				batch{sighting(arp(189, ip2, macA, late))}, batch{answer96},
				batch{sighting(arp(5, ip1, vrrp, wide, late))},
				batch{sighting(arp(215, ip1, macB, late)), answer96},
			},
			history: "07[5-215] ip[96-96] 0b[215-]",
		},
		{
			name: "a late sighting extends a binding or not, depending on whether a merged claim is loaded",
			steps: []any{
				batch{sighting(answer(89, ip1, noSource(), late))},
				batch{answer67},
				batch{sighting(arp(88, ip1, macB, late)), sighting(arp(26, ip1, macB, late))},
				batch{sighting(answer(471, ip1, noSource(), late))},
				batch{sighting(arp(245, ip1, macB, late)), answer67},
			},
			history: "0b[26-88] 0b[88-471] ip[89-89] ip[471-]",
		},
		// An answer that had joined one MAC joined another as well, once that one was known.
		{
			name: "an answer moves to a MAC that turned up later",
			steps: []any{
				batch{answer296}, batch{sighting(arp(235, ip1, phone, wide, late))},
				batch{sighting(arp(280, ip1, macA, wide, late)), answer296},
			},
			history: "01[235-280] 0a[280-]",
		},
		{
			name: "a gateway's answer is forgotten once another MAC has the address",
			steps: []any{
				batch{sighting(arp(95, ip1, vrrp, late)), answer253},
				batch{sighting(arp(135, ip1, phone, narrow, late))}, batch{answer253},
			},
			history: "07[95-135] 01[135-]",
		},
		// Which answers belong to a claim depended on which others were loaded.
		{
			name: "a late answer connects a claim to old history",
			steps: []any{
				batch{sighting(answer(8, ip1, wide, noSource(), late)), answer277},
				batch{sighting(answer(207, ip1, late)), answer277},
			},
		},
		{
			name: "a longer interval connects an answer that was too old before",
			steps: []any{
				batch{answer227}, batch{sighting(answer(151, ip1, late)), sighting(answer(240, ip1, wide, noSource(), late))},
			},
			history: "ip[227-]",
		},
		{
			name: "a claim ends with a binding that closes for absence",
			steps: []any{
				batch{answer142, sighting(answer(169, ip1, late))}, batch{sighting(arp(134, ip1, macA, late))},
				silent(ip1), batch{fullCycle(566), answer142},
			},
			history: "0a[134-202] ip[169-]",
		},
		{
			name: "a cycle comes again after a late answer made a claim",
			steps: []any{
				batch{cycle150}, batch{sighting(answer(100, ip1, late))}, batch{cycle150},
			},
			history: "ip[100-]", // it has had its chance of a MAC
		},
		// Which address was a device's last went by when its bindings ended, and that moved with
		// what was learned about another MAC.
		{
			name: "another MAC's late evidence changes a device's last known address",
			steps: []any{
				batch{sighting(answer(358, ip2, noSource(), late)), answer214},
				batch{sighting(answer(339, ip1, noSource(), late)), sighting(arp(78, ip2, phone, late))},
				batch{sighting(arp(215, ip1, phone, late))},
				batch{sighting(arp(384, ip2, phone, late)), sighting(arp(236, ip2, macA, late)), answer214},
			},
		},
		// Names followed the address to its next device.
		{
			name: "a provisional device's name moves to the next one",
			steps: []any{
				batch{sighting(answer(122, ip1, wide, noSource(), late)), name202},
				batch{sighting(answer(290, ip1, wide, noSource(), late)), sighting(arp(266, ip1, macA, narrow, late))},
				batch{name202},
			},
		},
		{
			name: "a name's first sighting moves back past another name",
			steps: []any{
				batch{sighting(arp(67, ip1, macA, late)), calls(named(identity.NameNetBIOS, 156, macA, "beta"))},
				batch{alphaEarly}, batch{calls(named(identity.NameNetBIOS, 167, macA, "alpha"))}, batch{alphaEarly},
			},
		},
		{
			name:   "a router answers before its MAC is seen",
			router: true,
			steps: []any{
				batch{answer171}, batch{sighting(arp(122, ip2, macA, narrow, late))}, batch{answer171},
			},
		},
		{
			name: "a MAC is split off in the same address space twice",
			steps: []any{
				batch{sighting(arp(25, ip1, macA, late))}, split("s2"), split("s2"),
			},
			history: "0a[25-]",
		},
	} {
		t.Run(g.name, func(t *testing.T) {
			t.Parallel()
			s := g.schedule()
			s.check = func() func(*world, []item) error {
				return func(w *world, applied []item) error {
					l := &lab{T: t, store: w.store}
					if g.history != "" && len(applied) == len(s.items) {
						l.want("bindings", l.history(ip1), g.history)
					}
					return nil
				}
			}
			if err := s.run(); err != nil {
				t.Error(err)
			}
		})
	}
}

// Two names from one source at the same instant are two names, not one delivered twice.
func TestSimultaneousNames(t *testing.T) {
	t.Parallel()
	for _, order := range [][2]string{{"alpha", "gamma"}, {"gamma", "alpha"}} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA))
		l.names(named(identity.NameMDNS, 14, ip1, order[0]))
		l.names(named(identity.NameMDNS, 14, ip1, order[1]))
		l.want("name", l.device(macA).PrimaryName().Name, "alpha")
	}
}

// A split takes along exactly what its MAC brought, however old, so evidence that's
// delivered again after it finds nothing to add.
func TestSplitTakesItsEvidenceAlong(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(40, ip1, macA, atSite("north")))
	early := saw(identity.MethodSNMPFDB, 5, "", macB, atSite("south"), receivedAt(50))
	l.apply(arp(30, ip2, macB, atSite("south")), early)
	name := named(identity.NameDHCP, 31, macB, "beta")
	l.names(named(identity.NameDHCP, 41, macA, "alpha"), name)
	a := l.device(macA).ID
	if _, err := l.merge(l.device(macB).ID, a, 60); err != nil {
		t.Fatal(err)
	}
	l.want("name of the merged device", l.byID(a).PrimaryName().Name, "alpha")
	made, _, err := l.split(a, macB, "", 70)
	if err != nil {
		t.Fatal(err)
	}
	d := l.byID(made)
	l.want("first and last seen", []time.Time{d.FirstSeen, d.LastSeen}, []time.Time{at(5), at(30)})
	l.want("site", d.Site, identity.SiteID("south"))
	l.want("name", d.PrimaryName().Name, "beta")
	l.want("name that stays", l.byID(a).PrimaryName().Name, "alpha")
	l.want("evidence delivered again", l.apply(early).Empty(), true)
	l.want("name delivered again", l.names(name).Empty(), true)
}
