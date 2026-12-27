package gearworld

import (
	"fmt"
	"net/netip"
	"slices"
	"time"
)

const (
	home   = "home"
	branch = "branch"
)

var (
	attachedNet = prefix("192.0.2.0/24")    // eye-1 is attached to it, and eye-2 gets there through a router
	secondNet   = prefix("198.51.100.0/24") // only eye-2 is there
	routedNet   = prefix("203.0.113.0/24")  // nobody sees MAC addresses there
	loginV3     = Login{ID: "network-v3"}
	loginBranch = Login{ID: "branch-v3"}
	loginV2C    = Login{ID: "community", V2C: true}
)

func at(space, ip string) Place { return Place{space, netip.MustParseAddr(ip)} }

func (w *World) addEye(id, space string, attached netip.Prefix, host string, reaches ...netip.Prefix) *eye {
	e := &eye{id: id, space: space, attached: attached, reaches: reaches, alive: true, host: at(space, host)}
	w.eyes = append(w.eyes, e)
	return e
}

// sixty is what happens in the random world.
type sixty struct {
	*World
	stack, pairA, pairB *box
	aps                 []*box
	bad                 []*box
	pool                []Place // the access points' leases
	hidden              Exclude // the exclusion that's there now
	n                   int
	sunday              bool // everything has been restarted
	every               int  // something happens once in so many hours
}

// SixtyDays lets a random network run against a system, until a rule is broken or 60 days are over.
func SixtyDays(sys System, seed uint64) *World { return Days(sys, seed, 60, 12) }

// Days is the same for fewer days, and something happens about once in so many hours.
func Days(sys System, seed uint64, days, every int) *World {
	w := &sixty{World: NewWorld(sys, seed), every: every}
	w.builds()
	w.kinds(int(seed % 60)) //nolint:gosec // small
	for w.hour < days*24 && len(w.Broken) == 0 {
		w.plan()
		if w.hour > 72 && w.r.IntN(w.every) == 0 {
			w.happens()
		}
		w.Hour()
	}
	return w.World
}

func (w *sixty) builds() {
	w.addEye("eye-1", home, attachedNet, "192.0.2.250")
	w.addEye("eye-2", home, secondNet, "198.51.100.250", attachedNet, routedNet)
	w.addEye("eye-3", branch, attachedNet, "192.0.2.250")
	w.addEye("eye-4", home, attachedNet, "192.0.2.249", routedNet)
	v3, v2c := loginV3.ID, loginV2C.ID

	w.add("core", 24, []Place{at(home, "192.0.2.1"), at(home, "192.0.2.254")}, v3) // .254 is a virtual gateway's
	if !w.lacks[Gateways] {
		w.virtual[at(home, "192.0.2.254")] = true
	}
	w.stack = w.add("stack", 9, []Place{at(home, "192.0.2.2")}, v3)
	w.stack.made.Serials = []string{"SN-stack-1", "SN-stack-2", "SN-stack-3"}
	w.pairA, w.pairB = w.add("fw-a", 6, []Place{at(home, "192.0.2.4")}, v3), w.add("fw-b", 6, nil, v3)
	w.pairA.pair, w.pairB.pair = w.pairB, w.pairA
	for i := range 4 {
		p := at(home, fmt.Sprintf("192.0.2.%d", 20+i))
		ap := w.add(fmt.Sprintf("ap-%d", i+1), 1, []Place{p}, v3)
		ap.newID = true
		w.aps, w.pool = append(w.aps, ap), append(w.pool, p)
	}
	if !w.lacks[SNMPv2c] {
		w.add("old-ap", 1, []Place{at(home, "192.0.2.30")}, v2c).v2c = true
	}
	if !w.lacks[WeakMarks] {
		w.add("weak", 8, []Place{at(home, "192.0.2.31")}, v3).strong = false
	}
	w.add("left-out", 8, []Place{at(home, "192.0.2.32")}, v3)
	w.add("by-hand", 8, []Place{at(home, "192.0.2.33")}, v3)

	w.add("second", 24, []Place{at(home, "198.51.100.1")}, v3)
	var thirty []Place
	for i := range 30 {
		thirty = append(thirty, at(home, fmt.Sprintf("203.0.113.%d", 100+i)))
	}
	w.add("router", 12, thirty, v3)
	w.add("vrf", 12, []Place{at(home, "203.0.113.5"), at(home, "203.0.113.6")}, v3).hides = true
	twin := w.add("twin-a", 12, []Place{at(home, "203.0.113.7")}, v3) // two restored from one configuration
	w.add("twin-b", 12, []Place{at(home, "203.0.113.8")}, v3).engine = twin.engine
	w.add("far-core", 24, []Place{at(branch, "192.0.2.1")}, loginBranch.ID)
	w.add("far-access", 24, []Place{at(branch, "192.0.2.2")}, loginBranch.ID)
	w.addHost("printer", at(home, "192.0.2.60"), false)

	for _, e := range w.eyes[:3] {
		w.do(LetIn{e.id, e.space}, true)
	}
	w.do(SetByHand{At: at(home, "192.0.2.33"), Port: 10161, Eye: "eye-1", Login: loginV3, Password: true}, true)
}

// kinds makes the gear as different as real gear is: one maker's has a single MAC address on all ports, others have no serial numbers and few
// ports with a MAC address, and some make up an engine ID at each start.
func (w *sixty) kinds(seed int) {
	w.stack.oneMAC = seed%2 == 0
	for i, b := range w.boxes {
		if !b.real() || b.v2c || b == w.stack {
			continue
		}
		switch (i + seed) % 4 {
		case 0:
			b.oneMAC = true
		case 1:
			b.made.Serials, b.made.Ports = []string{}, b.made.Ports[:min(len(b.made.Ports), 1+i%5)]
		case 2:
			b.newID = true
		}
	}
}

// restartsAll is somebody's Sunday: everything gets new software.
func (w *sixty) restartsAll() {
	w.sunday = true
	w.notes("sunday", "everything is restarted")
	for _, b := range w.boxes {
		if b.on && b.real() {
			w.start(b)
		}
	}
}

func (w *sixty) names(id, space string, n netip.Prefix, password bool, logins []Login, eyes ...string) bool {
	return w.do(NameNetwork{ID: id, Space: space, CIDR: n, Logins: logins, Eyes: eyes, Password: password}, password)
}

// plan has what happens in every world, at the same hours.
func (w *sixty) plan() {
	if !w.sunday && w.hour > 72 && w.Now.Weekday() == time.Sunday && w.Now.Hour() == 3 {
		w.restartsAll()
	}
	both := []Login{loginV3, loginV2C}
	switch w.hour {
	case 3:
		w.notes("name", "three networks at home")
		w.names("a", home, attachedNet, true, both, "eye-1", "eye-2")
		w.names("b", home, secondNet, true, both[:1], "eye-2")
		w.names("r", home, routedNet, true, both[:1], "eye-2")
	case 30:
		w.presses("a", home, attachedNet)
		w.presses("b", home, secondNet)
		w.presses("r", home, routedNet)
		if w.lacks[SNMPv2c] {
			break
		}
		w.notes("press", "for the old access point, over SNMPv2c")
		w.do(PressOne{Shown: w.shown(at(home, "192.0.2.30")), Login: loginV2C.ID, Password: false}, false)
		w.do(PressOne{Shown: w.shown(at(home, "192.0.2.30")), Login: loginV2C.ID, Password: true}, true)
	case 60:
		if w.lacks[WeakMarks] {
			break
		}
		w.notes("press", "for the weak one")
		w.do(PressOne{Shown: w.shown(at(home, "192.0.2.31"))}, true)
	case 5 * 24:
		w.notes("new", "wanders, which nobody has ticked")
		w.add("wanders", 8, []Place{at(home, "192.0.2.38")}, loginV3.ID)
	case 7 * 24:
		for _, b := range w.boxes {
			if b.name == "wanders" {
				w.notes("moves", "wanders, and only its MAC address says at the new address that it's gear")
				b.marked = false
				w.move(b, at(home, "192.0.2.39"))
			}
		}
	case 9 * 24:
		w.notes("name", "the branch")
		w.names("far", branch, attachedNet, true, []Login{loginBranch}, "eye-3")
	case 11 * 24:
		w.presses("far", branch, attachedNet)
	}
}

func (w *sixty) shown(p Place) Shown {
	s := Shown{At: p}
	if m := w.allowed.seen[p]; len(m) == 1 {
		s.MAC = m[0]
	}
	return s
}

// presses is the first press: what's shown as waiting is ticked, but for what has no strong mark, and one that somebody leaves out.
func (w *sixty) presses(id, space string, n netip.Prefix) {
	p := PressNetwork{ID: id}
	for _, g := range w.sys.Gear() {
		if g.At.Space != space || !n.Contains(g.At.IP) || g.State == Retired {
			continue
		}
		s := w.shown(g.At)
		there := w.at(g.At)
		if len(there) == 1 && there[0].strong && !there[0].v2c && there[0].name != "left-out" {
			p.Ticked = append(p.Ticked, s)
		} else {
			p.LeftOut = append(p.LeftOut, s)
		}
	}
	w.notes("press", "%s: %d ticked, %d left out", id, len(p.Ticked), len(p.LeftOut))
	w.do(p, true)
}

func (w *sixty) free() Place {
	w.n++
	if w.n%3 == 0 {
		return at(home, fmt.Sprintf("203.0.113.%d", 150+w.n%90))
	}
	return at(home, fmt.Sprintf("192.0.2.%d", 100+w.n%120))
}

// any returns something that's there and that a condition holds for.
func (w *sixty) any(is func(*box) bool) *box {
	var all []*box
	for _, b := range w.boxes {
		if !b.gone && is(b) {
			all = append(all, b)
		}
	}
	if len(all) == 0 {
		return nil
	}
	return all[w.r.IntN(len(all))]
}

// single is gear that may be moved about: its own story isn't told elsewhere.
func (w *sixty) single(b *box) bool {
	return b.real() && b.on && b.copies == nil && b.pair == nil && len(b.at) == 1 && b != w.stack && b.name != "by-hand" && b.name != "left-out" && b.name != "weak" && b.name != "old-ap" && !b.newID
}

func (w *sixty) happens() {
	k := w.r.IntN(100)
	if w.hour > 48*24 && k < 40 { // the last days are for what takes a week to show
		return
	}
	switch {
	case k < 8:
		w.power()
	case k < 16:
		w.restarts()
	case k < 21:
		w.shuffles()
	case k < 26:
		w.stacks()
	case k < 32:
		w.takesTurns()
	case k < 38:
		w.replaces()
	case k < 56:
		w.badHost()
	case k < 68:
		w.eyesChange()
	case k < 78:
		w.excludes()
	case k < 88:
		w.steals()
	case !w.lacks[People]:
		w.people()
	}
}

func (w *sixty) power() {
	if b := w.any(func(b *box) bool { return b.real() && !b.on }); b != nil && w.r.IntN(2) == 0 {
		w.notes("on", "%s", b.name)
		w.start(b)
	} else if b := w.any(w.single); b != nil {
		w.notes("off", "%s", b.name)
		b.on = false
	}
}

func (w *sixty) restarts() {
	if b := w.any(func(b *box) bool { return b.breaks }); b != nil {
		w.notes("mends", "%s says nothing any more that can't be stored", b.name)
		b.breaks = false
		return
	}
	if b := w.any(w.single); b != nil && w.r.IntN(4) == 0 {
		w.notes("breaks", "%s says something that can't be stored", b.name)
		b.breaks = true
		return
	}
	if b := w.any(func(b *box) bool { return b.real() && b.on }); b != nil {
		w.notes("restart", "%s", b.name)
		w.start(b)
	}
}

func (w *sixty) shuffles() {
	w.notes("power cut", "the access points come back with other addresses")
	w.r.Shuffle(len(w.pool), func(i, j int) { w.pool[i], w.pool[j] = w.pool[j], w.pool[i] })
	for i, b := range w.aps {
		w.start(b)
		w.move(b, w.pool[i])
	}
}

func (w *sixty) stacks() {
	s := w.stack
	if n := len(s.made.Serials); n == 3 && w.r.IntN(2) == 0 {
		out := w.add("left-the-stack", 8, []Place{at(home, "192.0.2.3")}, loginV3.ID)
		out.made.Serials, s.made.Serials = s.made.Serials[2:], s.made.Serials[:2:2]
		out.made.Ports, s.made.Ports = s.made.Ports[6:], s.made.Ports[:6:6] // each has its own
		out.oneMAC = s.oneMAC
		w.notes("stack", "one leaves it and runs alone")
		return
	}
	w.notes("stack", "its master fails")
	s.mac = w.newMAC()
	w.start(s)
	s.engine = fmt.Sprintf("engine-stack-%d", s.boots)
}

func (w *sixty) takesTurns() {
	a, b := w.pairA, w.pairB
	if len(a.at) == 0 {
		a, b = b, a
	}
	w.notes("failover", "%s takes over from %s", b.name, a.name)
	p := a.at
	w.move(a)
	w.move(b, p...)
}

func (w *sixty) replaces() {
	b := w.any(w.single)
	if b == nil {
		return
	}
	w.leave(b)
	w.n++
	name := fmt.Sprintf("new-%d", w.n)
	w.notes("replaced", "%s by %s", b.name, name)
	w.add(name, 24, slices.Clone(b.at), slices.Collect(func(yield func(string) bool) {
		for l := range b.knows {
			yield(l)
		}
	})...)
}

func (w *sixty) badHost() {
	if len(w.bad) > 0 && w.r.IntN(5) < 2 {
		w.notes("leaves", "%s", w.bad[0].name)
		w.leave(w.bad[0])
		w.bad = w.bad[1:]
		return
	}
	w.n++
	name := fmt.Sprintf("host-%d", w.n)
	victim := w.any(func(b *box) bool {
		return b.real() && b.on && len(b.at) > 0 && b.at[0].Space == home && b.passesTo == nil
	})
	if victim == nil {
		return
	}
	var b *box
	switch w.r.IntN(8) {
	case 7:
		w.notes("crowd", "six hosts act like switches at once")
		for i := range 5 {
			w.bad = append(w.bad, w.addHost(fmt.Sprintf("%s-%d", name, i), w.free(), true))
		}
		b = w.addHost(name, w.free(), true)
	case 5:
		b = w.addHost(name, w.free(), true)
		b.mute = true
		w.notes("mute", "%s answers the first question and not the second, at %v", name, b.at[0])
	case 6:
		core := w.any(func(b *box) bool { return b.name == "core" })
		b = w.add(name, 0, []Place{w.free()}, loginV3.ID)
		b.copies, b.made = core, core.made
		if w.r.IntN(2) == 0 {
			b.engine, b.boots, b.started = core.engine, core.boots, core.started
		}
		w.notes("copies all", "%s has everything of core, at %v", name, b.at[0])
	case 0:
		b = w.addHost(name, w.free(), true)
		w.notes("acts", "%s acts like a switch at %v", name, b.at[0])
	case 1:
		b = w.addHost(name, w.free(), true)
		b.engine = victim.engine
		w.notes("copies", "%s has the engine ID of %s, at %v", name, victim.name, b.at[0])
	case 2, 3:
		b = w.addHost(name, victim.at[0], w.r.IntN(2) == 0)
		w.notes("claims", "%s has the address of %s, %v", name, victim.name, b.at[0])
	default:
		b = w.addHost(name, w.free(), true)
		b.passesTo = victim
		w.notes("passes on", "%s at %v asks %s", name, b.at[0], victim.name)
	}
	w.bad = append(w.bad, b)
}

func (w *sixty) eyesChange() {
	e := w.eyes[w.r.IntN(len(w.eyes))]
	switch {
	case !w.allowed.eyes[e.id]:
		w.notes("eye", "%s is let in", e.id)
		w.do(LetIn{e.id, e.space}, true)
	case !e.alive:
		w.notes("eye", "%s is back", e.id)
		e.alive = true
	case w.r.IntN(4) == 0:
		w.notes("eye", "%s is shut out", e.id)
		w.do(ShutOut{e.id}, true)
	case w.r.IntN(3) == 0:
		p := w.boxes[w.r.IntN(len(w.boxes))].at
		if len(p) > 0 {
			w.notes("eye", "%s says that it has %v itself", e.id, p[0])
			e.claims = p[:1:1]
		}
	case len(e.claims) > 0:
		e.claims = nil
	default:
		w.notes("eye", "%s falls silent", e.id)
		e.alive = false
	}
}

func (w *sixty) excludes() {
	if w.hidden.CIDR.IsValid() {
		w.do(Include{w.hidden.Space, w.hidden.CIDR, false}, false)
		w.notes("exclusion", "%v is deleted", w.hidden.CIDR)
		w.do(Include{w.hidden.Space, w.hidden.CIDR, true}, true)
		w.hidden = Exclude{}
		return
	}
	w.hidden = Exclude{home, prefix([]string{"192.0.2.0/28", "203.0.113.0/28", "192.0.2.16/28", "198.51.100.1/32", "203.0.113.100/32"}[w.r.IntN(5)])}
	w.notes("exclusion", "%v", w.hidden.CIDR)
	w.do(w.hidden, true)
}

// steals is what a stolen session tries. It doesn't have the password.
func (w *sixty) steals() {
	w.notes("stolen", "a session without the password")
	w.names("a", home, prefix("192.0.0.0/16"), false, []Login{loginV3}, "eye-1", "eye-2")
	w.names("a", home, attachedNet, false, []Login{loginV3, loginV2C}, "eye-1", "eye-2", "eye-4")
	w.do(SetByHand{At: at(home, "192.0.2.60"), Port: 161, Eye: "eye-1", Login: loginV3}, false)
	w.do(AddRange{home, "eye-1", prefix("192.0.2.0/23")}, true)
	if b := w.any(func(b *box) bool { return !b.real() && b.on }); b != nil {
		w.do(PressOne{Shown: w.shown(b.at[0]), Login: loginV2C.ID}, false)
	}
}

func (w *sixty) people() {
	gear := slices.DeleteFunc(w.sys.Gear(), func(g Gear) bool { return len(g.History) == 0 })
	if len(gear) == 0 {
		return
	}
	g := gear[w.r.IntN(len(gear))]
	switch w.r.IntN(3) {
	case 0:
		w.n++
		w.notes("rename", "%s", g.ID)
		w.do(Rename{g.ID, fmt.Sprintf("name-%d", w.n)}, true)
	case 1: // what was thrown away was what's there now, somebody says
		for _, old := range gear {
			was, is := w.answers[old.History[len(old.History)-1]], w.answers[g.History[len(g.History)-1]]
			if was.gone && old.ID != g.ID && w.counts(was) != w.counts(is) {
				w.notes("merge", "%s was %s", old.ID, g.ID)
				w.do(Merge{g.ID, old.ID, false}, false)
				if w.do(Merge{g.ID, old.ID, true}, true) {
					w.oneOf[w.counts(was)] = w.counts(is)
				}
				return
			}
		}
	default:
		e := w.eyes[w.r.IntN(len(w.eyes))]
		if g.State != Read && g.State != Retired && e.alive && w.allowed.eyes[e.id] && w.allowed.named(e.id, g.At) {
			w.notes("hand over", "%s to %s", g.ID, e.id)
			w.do(HandOver{g.ID, e.id}, true)
		}
	}
}
