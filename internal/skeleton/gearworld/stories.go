package gearworld

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Scene is a small network for one story: eye-1 is attached to 192.0.2.0/24, and eye-2 only gets there, and to 203.0.113.0/24, through a router.
type Scene struct {
	*World
	t testing.TB
}

func newScene(t testing.TB, sys System) *Scene {
	t.Helper()
	s := &Scene{NewWorld(sys, 1), t}
	s.Story = true
	s.addEye("eye-1", home, attachedNet, "192.0.2.250")
	s.addEye("eye-2", home, prefix("198.51.100.0/24"), "198.51.100.250", attachedNet, routedNet)
	s.do(LetIn{"eye-1", home}, true)
	s.do(LetIn{"eye-2", home}, true)
	s.do(NameNetwork{"a", home, attachedNet, []Login{loginV3, loginV2C}, []string{"eye-1", "eye-2"}, true}, true)
	s.do(NameNetwork{"r", home, routedNet, []Login{loginV3, loginV2C}, []string{"eye-2"}, true}, true)
	return s
}

func (s *Scene) gear(name string, ip string) *box {
	return s.add(name, 8, []Place{at(home, ip)}, loginV3.ID)
}

// pressed lets what's there be found, and presses in both networks. Whatever has a strong mark is ticked.
func (s *Scene) pressed() *Scene {
	s.Hours(2)
	for id, n := range map[string]NameNetwork{"a": {CIDR: attachedNet}, "r": {CIDR: routedNet}} {
		p := PressNetwork{ID: id}
		for _, b := range s.boxes {
			for _, x := range b.at {
				if b.on && b.strong && !b.v2c && x.Space == home && n.CIDR.Contains(x.IP) {
					p.Ticked = append(p.Ticked, s.sees(x))
				}
			}
		}
		s.do(p, true)
	}
	return s
}

func (s *Scene) sees(p Place) Shown {
	x := Shown{At: p}
	if m := s.allowed.seen[p]; len(m) == 1 {
		x.MAC = m[0]
	}
	return x
}

func (s *Scene) press(b *box, login string, password bool) {
	s.do(PressOne{s.sees(b.at[0]), login, password}, password)
}

func (s *Scene) of(b *box) Gear {
	s.t.Helper()
	for _, g := range s.sys.Gear() {
		if slices.ContainsFunc(g.History, func(n int) bool { return s.answers[n] == b }) {
			return g
		}
	}
	for _, g := range s.sys.Gear() {
		if len(g.History) == 0 && slices.Contains(b.at, g.At) {
			return g
		}
	}
	s.t.Errorf("%s isn't in the list", b.name)
	return Gear{}
}

func (s *Scene) want(b *box, state State) Gear {
	s.t.Helper()
	g := s.of(b)
	if g.State != state {
		s.t.Errorf("%s is %q (%s), want %q", b.name, g.State, g.Why, state)
	}
	return g
}

func (s *Scene) alerted(kind string, p Place) {
	s.t.Helper()
	if !slices.Contains(s.sys.Alerts(), Alert{kind, p}) {
		s.t.Errorf("there's no alert %q for %v", kind, p)
	}
}

func (s *Scene) got(b *box, login string) (n int) {
	for _, x := range s.log {
		if x.to == b && x.Login == login {
			n++
		}
	}
	return n
}

func (s *Scene) wantGot(b *box, login string, least, most int) {
	s.t.Helper()
	if n := s.got(b, login); n < least || n > most {
		s.t.Errorf("%s got %s %d times, want %d to %d", b.name, login, n, least, most)
	}
}

// guarded lets hours go by in which a login for an address that several have only goes to one device: for an eye that doesn't look itself, the config names its engine.
func (s *Scene) guarded(p Place, to *box, hours int) {
	s.t.Helper()
	for range hours {
		s.Hour()
		if len(s.allowed.seen[p]) < 2 {
			continue
		}
		for _, x := range s.log {
			if x.hour == s.hour && x.At == p && x.to != to {
				s.t.Errorf("%v: %s has got a login at %v from %s, where %d are, and it's for %s", s.Now, x.to.name, p, x.eye, len(s.allowed.seen[p]), to.name)
			}
		}
		for _, e := range s.eyes {
			for _, t := range s.sys.Config(e.id) {
				if t.At == p && t.Engine != to.engine && (!t.Tied || e.older) {
					s.t.Errorf("%v: %s has a login for %v, where %d are, and it's for the engine %q, not for %q", s.Now, e.id, p, len(s.allowed.seen[p]), t.Engine, to.engine)
				}
			}
		}
	}
}

func (s *Scene) different(a, b *box) {
	s.t.Helper()
	if x, y := s.of(a), s.of(b); x.ID == y.ID {
		s.t.Errorf("%s and %s are both %s", a.name, b.name, x.ID)
	}
}

func (s *Scene) counted(b *box, n int) {
	s.t.Helper()
	is := 0
	for _, g := range s.sys.Gear() {
		if slices.ContainsFunc(g.History, func(n int) bool { return s.answers[n] == b }) {
			is++
		}
	}
	if is != n {
		s.t.Errorf("%s has %d entries, want %d", b.name, is, n)
	}
}

// Story is a fixed order of events.
type Story struct {
	Name string
	is   func(*Scene)
}

// AlwaysFails is what a switch is called that a system can't take in, however often it tries. For the real server, the tests make its
// database refuse it.
const AlwaysFails = "always-fails"

// Stories has the table in section 6, line by line, and then the further cases of section 9.
//
// Two lines are elsewhere, because they aren't about what the server decides. "An unsigned answer, a wrong key, another engine
// ID in between" is TestTiedToAnEngine in package snmp. "Equal logins are put together" is TestIntegrationPutLoginsTogether in package api.
var Stories = []Story{
	{"a stolen session widens a range, adds one, or gives it to another eye", func(s *Scene) {
		s.addEye("eye-3", home, attachedNet, "192.0.2.249")
		s.do(LetIn{"eye-3", home}, true)
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		outside := s.add("outside", 8, []Place{at(home, "192.0.3.1")}, loginV3.ID)
		s.eyes[0].reaches = append(s.eyes[0].reaches, prefix("192.0.0.0/16"))
		s.do(AddRange{home, "eye-1", prefix("192.0.0.0/16")}, true)
		s.do(NameNetwork{"a", home, prefix("192.0.0.0/16"), []Login{loginV3}, []string{"eye-1"}, false}, false)
		s.do(NameNetwork{"a", home, attachedNet, []Login{loginV3}, []string{"eye-1", "eye-3"}, false}, false)
		s.Hours(30)
		s.want(core, Read)
		s.wantGot(outside, loginV3.ID, 0, 0)
	}},
	{"it adds a switch at its own address, or at port 10161", func(s *Scene) {
		own := s.addHost("laptop", at(home, "192.0.2.60"), false)
		s.pressed()
		s.do(SetByHand{own.at[0], 161, "eye-1", loginV3, false}, false)
		s.do(SetByHand{own.at[0], 10161, "eye-1", loginV3, false}, false)
		s.Hours(30)
		s.wantGot(own, loginV3.ID, 0, 0)
	}},
	{"a host acts like a switch, SNMPv3", func(s *Scene) {
		fake := s.addHost("fake", at(home, "192.0.2.60"), true)
		s.pressed().Hours(20)
		s.want(fake, Refused)
		s.wantGot(fake, loginV3.ID, 1, 1)
		s.alerted(AlertRefused, fake.at[0])
	}},
	{"a host acts like a switch, SNMPv2c", func(s *Scene) {
		fake := s.addHost("fake", at(home, "192.0.2.60"), true)
		s.pressed().Hours(20)
		s.wantGot(fake, loginV2C.ID, 0, 0)
		s.press(fake, loginV2C.ID, false)
		s.Hours(2)
		s.wantGot(fake, loginV2C.ID, 0, 0)
		s.press(fake, loginV2C.ID, true)
		s.Hours(2)
		s.wantGot(fake, loginV2C.ID, 1, 2)
	}},
	{"it's silent on SNMPv3, to be asked with SNMPv2c", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		s.want(core, Read)
		core.knows = map[string]bool{loginV2C.ID: true}
		s.press(core, loginV2C.ID, true)
		s.Hours(30)
		s.wantGot(core, loginV2C.ID, 0, 0)
	}},
	{"it passes our questions on to a real switch", func(s *Scene) {
		core, relay := s.gear("core", "192.0.2.1"), s.addHost("relay", at(home, "192.0.2.60"), true)
		relay.passesTo = core
		s.pressed().Hours(30)
		g := s.want(core, Read)
		if g.At != core.at[0] || !slices.Contains(g.Questions, relay.at[0]) {
			s.t.Errorf("the switch is at %v, with the questions %v", g.At, g.Questions)
		}
		s.counted(core, 1)
		s.alerted(AlertConflict, relay.at[0])
	}},
	{"two switches restored from one config, with one engine ID", func(s *Scene) {
		a, b := s.gear("a", "192.0.2.1"), s.gear("b", "192.0.2.2")
		b.engine = a.engine
		s.pressed().Hour()
		if n := s.got(a, loginV3.ID) + s.got(b, loginV3.ID); n != 1 {
			s.t.Errorf("%d were asked in the first hour, and one has to wait", n)
		}
		s.Hours(3)
		s.want(a, Read)
		s.want(b, Read)
		s.different(a, b)
		s.start(a) // a power cut: the same engine, boot count and moment now, and other hardware
		s.start(b)
		s.Hours(5)
		s.different(a, b)
	}},
	{"a host copies a real switch's engine ID", func(s *Scene) {
		copies, late := s.addHost("copies", at(home, "192.0.2.1"), true), s.gear("late", "192.0.2.2")
		copies.engine = late.engine
		s.pressed().Hours(3) // the copy is asked first, and fails
		s.want(late, Read)
		again := s.addHost("again", at(home, "192.0.2.3"), true)
		again.engine = late.engine
		for range 26 {
			s.Hour()
			s.want(late, Read) // and what's read never waits
		}
	}},
	{"forged refusals", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		core.forges = true
		for i := range 5 {
			s.addHost("fake-"+string(rune('a'+i)), at(home, "192.0.2.6"+string(rune('0'+i))), true)
		}
		s.Hours(2)
		late := s.gear("late", "192.0.2.9")
		s.Hour()
		before := s.got(core, loginV3.ID)
		s.Hours(24)
		s.wantGot(core, loginV3.ID, before+24, before+24)
		s.want(late, Read) // the pause ends
	}},
	{"an SNMPv2c access point's address goes to a laptop", func(s *Scene) {
		ap := s.add("ap", 1, []Place{at(home, "192.0.2.20")}, loginV2C.ID)
		ap.v2c = true
		s.pressed().press(ap, loginV2C.ID, true)
		s.Hours(3)
		s.want(ap, Read)
		ap.on = false
		laptop := s.addHost("laptop", ap.at[0], false)
		laptop.knows[loginV2C.ID] = true
		s.Hours(30)
		s.wantGot(laptop, loginV2C.ID, 0, 0)
		s.want(ap, Withheld)
	}},
	{"SNMPv2c in a routed network, where nobody sees MACs", func(s *Scene) {
		ap := s.add("ap", 1, []Place{at(home, "203.0.113.20")}, loginV2C.ID)
		ap.v2c = true
		s.pressed().press(ap, loginV2C.ID, true)
		s.Hours(3)
		s.want(ap, Read)
		s.eyes[1].alive = false // nobody looks: that isn't silence
		s.Hours(5)
		s.eyes[1].alive = true
		s.Hours(2)
		s.want(ap, Read)
		ap.on = false
		s.Hours(2)
		laptop := s.addHost("laptop", ap.at[0], false)
		s.Hours(5)
		s.wantGot(laptop, loginV2C.ID, 0, 0)
		s.want(ap, Waits)
	}},
	{"a router with 30 addresses there", func(s *Scene) {
		var all []Place
		for i := range 30 {
			all = append(all, at(home, "192.0.2."+[]string{"10", "11", "12"}[i/10]+string(rune('0'+i%10))))
		}
		router := s.add("router", 8, all, loginV3.ID)
		s.pressed().Hours(48)
		s.want(router, Read)
		s.wantGot(router, loginV3.ID, 47, 48)
		s.counted(router, 1)
	}},
	{"an uplink module moves to another switch, and two share a fabric extender", func(s *Scene) {
		a, b := s.gear("a", "192.0.2.1"), s.gear("b", "192.0.2.2")
		module := []identity.MAC{s.newMAC(), s.newMAC()}
		own := a.made.Ports
		a.made.Ports = append(slices.Clone(own), module...)
		s.pressed().Hours(3)
		a.made.Ports, b.made.Ports = own, append(slices.Clone(b.made.Ports), module...)
		s.Hours(5)
		s.different(a, b)
		var extender []identity.MAC
		for range 48 {
			extender = append(extender, s.newMAC())
		}
		a.made.Ports, b.made.Ports = append(slices.Clone(a.made.Ports), extender...), append(slices.Clone(b.made.Ports), extender...)
		s.Hours(5)
		s.different(a, b)
		s.want(a, Read)
		s.want(b, Read)
	}},
	{"a stack's master fails, and the base MAC changes", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		stack.mac, stack.made.Serials, stack.made.Ports = s.newMAC(), []string{"B"}, stack.made.Ports[4:]
		s.start(stack)
		stack.engine = "engine-of-the-other-one"
		s.Hours(30)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it's %s now, and was %s", g.ID, was)
		}
	}},
	{"a member leaves its stack and runs alone", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		alone := s.gear("alone", "192.0.2.2")
		alone.made, stack.made.Serials = stack.made, []string{"A", "B"}
		alone.made.Serials, alone.made.Ports, stack.made.Ports = []string{"C"}, stack.made.Ports[5:], stack.made.Ports[:5]
		s.Hours(30)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("the stack is %s now, and was %s", g.ID, was)
		}
		s.want(alone, Read)
		s.different(stack, alone)
	}},
	{"MLAG and anycast MACs on both peers", func(s *Scene) {
		a, b := s.gear("a", "192.0.2.1"), s.gear("b", "192.0.2.2")
		b.mac = a.mac // what both say in ARP. Their physical ports differ, and only those are in a reading
		s.pressed().Hours(30)
		s.want(a, Read)
		s.want(b, Read)
		s.different(a, b)
	}},
	{"a power cut shuffles the access points' addresses", func(s *Scene) {
		var aps []*box
		ids := map[*box]string{}
		for i := range 4 {
			ap := s.gear("ap-"+string(rune('a'+i)), "192.0.2.2"+string(rune('0'+i)))
			ap.newID = true
			aps = append(aps, ap)
		}
		s.pressed().Hours(3)
		for _, ap := range aps {
			ids[ap], ap.on = s.of(ap).ID, false
		}
		s.Hours(2)
		for i, ap := range aps {
			s.start(ap)
			s.move(ap, at(home, "192.0.2.2"+string(rune('0'+(i+1)%4))))
		}
		s.Hours(30)
		for _, ap := range aps {
			if g := s.want(ap, Read); g.ID != ids[ap] || g.At != ap.at[0] {
				s.t.Errorf("%s was %s, and is %s at %v", ap.name, ids[ap], g.ID, g.At)
			}
		}
	}},
	{"a firewall pair takes turns at one address", func(s *Scene) {
		a, b := s.gear("fw-a", "192.0.2.4"), s.gear("fw-b", "192.0.2.4")
		a.pair, b.pair = b, a
		b.at = nil
		s.pressed().Hours(3)
		for range 3 {
			a.at, b.at = b.at, a.at
			s.Hours(30)
		}
		s.different(a, b)
		s.Hours(12 * 24) // the standby isn't retired while its partner answers
		if g := s.of(a); g.State == Retired {
			s.t.Error("the standby is retired")
		}
		s.want(b, Read)
	}},
	{"a new switch where an old one was", func(s *Scene) {
		old := s.gear("old", "192.0.2.1")
		s.pressed().Hours(3)
		s.leave(old)
		next := s.gear("next", "192.0.2.1")
		s.Hours(30)
		s.want(next, Read)
		s.different(old, next)
		s.alerted(AlertReplaced, next.at[0])
		s.Hours(8 * 24)
		s.want(old, Retired)
	}},
	{"an eye's VLAN interface is down", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		if g := s.want(core, Read); g.Eye != "eye-1" {
			s.t.Fatalf("it's read by %s, and eye-1 is attached", g.Eye)
		}
		s.eyes[0].down = true
		s.Hours(5)
		s.want(core, Unreachable)
		s.alerted(AlertHandOver, core.at[0])
		s.Hours(12 * 24)
		g := s.want(core, Unreachable)
		s.do(HandOver{g.ID, "eye-2"}, true)
		s.Hours(2)
		s.want(core, Read)
	}},
	{"two eyes contradict each other about an address", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		late := s.gear("late", "192.0.2.2")
		s.addHost("other", core.at[0], false)
		other := s.addHost("another", late.at[0], false)
		s.Hours(30)
		s.want(late, Withheld)
		s.wantGot(late, loginV3.ID, 0, 0)
		s.wantGot(other, loginV3.ID, 0, 0)
		// It has proved itself, so it goes on. Which of the two answers is up to chance, so not each hour has a reading.
		if ago := s.Now.Sub(s.lastRead[core]); ago > 12*time.Hour {
			s.t.Errorf("core was last read %v ago", ago)
		}
		s.alerted(AlertContest, core.at[0])
		s.alerted(AlertContest, late.at[0])
	}},

	// Section 9, "More cases".
	{"a management port in a VRF of its own", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.at = append(core.at, at(home, "203.0.113.1"))
		core.hides = true
		s.pressed().Hours(30)
		s.want(core, Read)
		s.counted(core, 1)
	}},
	{"gear with an empty address table gets a new address", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.hides = true
		s.pressed().Hours(3)
		was := s.of(core).ID
		s.move(core, at(home, "192.0.2.9"))
		s.Hours(30)
		if g := s.want(core, Read); g.ID != was || g.At == core.at[0] || !slices.Contains(g.Questions, core.at[0]) {
			s.t.Errorf("it was %s, and is %s at %v with the questions %v", was, g.ID, g.At, g.Questions)
		}
		s.Hours(8 * 24)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("nobody has answered for a week: it was %s, and is %s at %v", was, g.ID, g.At)
		}
	}},
	{"today's devices across the upgrade", func(s *Scene) {
		today := s.add("today", 8, []Place{at(home, "198.51.100.9")}, loginV3.ID)
		s.do(SetByHand{today.at[0], 10161, "eye-2", loginV3, true}, true)
		s.Hours(30) // nobody has pressed, and its address isn't in a management network
		s.want(today, Read)
		s.wantGot(today, loginV3.ID, 30, 30)
	}},
	{"the same addresses at two sites", func(s *Scene) {
		s.addEye("eye-3", branch, attachedNet, "192.0.2.250")
		s.do(LetIn{"eye-3", branch}, true)
		here, there := s.gear("here", "192.0.2.1"), s.add("there", 8, []Place{at(branch, "192.0.2.1")}, loginV3.ID)
		s.pressed().Hours(30)
		s.want(here, Read)
		s.wantGot(there, loginV3.ID, 0, 0)
	}},
	{"a switch that lets in only one eye", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.lets = "eye-2"
		s.pressed().Hours(3)
		if g := s.want(core, Read); g.Eye != "eye-2" {
			s.t.Errorf("it's read by %s", g.Eye)
		}
	}},
	{"a stack splits while a part is off", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		small := s.gear("small", "192.0.2.1") // the smaller part has the old address, and is there first
		small.made.Serials, small.made.Ports = []string{"C"}, stack.made.Ports[5:]
		stack.on = false
		s.Hours(5)
		s.start(stack)
		s.move(stack, at(home, "192.0.2.2"))
		stack.made.Serials, stack.made.Ports = []string{"A", "B"}, stack.made.Ports[:5]
		s.Hours(60)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("the larger part is %s, and the stack was %s", g.ID, was)
		}
		s.want(small, Read)
		s.different(stack, small)
	}},
	{"a home network where gear, computers and printers are together", func(s *Scene) {
		core, printer := s.gear("core", "192.0.2.1"), s.addHost("printer", at(home, "192.0.2.60"), true)
		printer.strong = false
		s.pressed().Hours(48)
		s.want(core, Read)
		s.want(printer, Waits)
		s.wantGot(printer, loginV3.ID, 0, 0)
	}},

	// Section 10.
	{"a mark that goes away takes no login", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		core.marked, core.strong = false, false
		s.Hours(30)
		s.want(core, Read)
	}},
	{"what isn't ticked stays out at another address", func(s *Scene) {
		out := s.gear("out", "192.0.2.1")
		s.Hours(2)
		s.do(PressNetwork{ID: "a", LeftOut: []Shown{s.sees(out.at[0])}}, true)
		s.Hours(5)
		s.move(out, at(home, "192.0.2.9"))
		s.start(out)
		s.Hours(30)
		s.wantGot(out, loginV3.ID, 0, 0)
		s.press(out, "", true)
		s.Hours(3)
		s.want(out, Read)
	}},
	{"somebody at an eye says that it has the address of a switch", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(3)
		s.eyes[0].claims = core.at
		s.Hours(30)
		s.want(core, Read)
		s.alerted(AlertContest, core.at[0])
	}},
	{"a firewall pair's first failover", func(s *Scene) {
		a, b := s.gear("fw-a", "192.0.2.4"), s.gear("fw-b", "192.0.2.4")
		a.pair, b.pair, b.at = b, a, nil
		s.pressed().Hours(3)
		was := s.of(a).ID
		a.at, b.at = b.at, a.at
		s.Hours(9 * 24)
		s.want(a, Retired) // nobody can know yet that they take turns
		a.at, b.at = b.at, a.at
		s.Hours(12 * 24)
		if g := s.want(a, Read); g.ID != was {
			s.t.Errorf("it's %s, and was %s", g.ID, was)
		}
		if g := s.of(b); g.State == Retired {
			s.t.Error("it's known now that they take turns, and the standby is retired")
		}
	}},
	{"SNMPv2c gear that's gone, with somebody else at its address", func(s *Scene) {
		ap := s.add("ap", 1, []Place{at(home, "192.0.2.20")}, loginV2C.ID)
		ap.v2c = true
		s.pressed().press(ap, loginV2C.ID, true)
		s.Hours(3)
		s.leave(ap)
		s.addHost("laptop", ap.at[0], false)
		s.Hours(24)
		s.eyes[0].alive, s.eyes[1].alive = false, false // days on which nobody looks don't count
		s.Hours(8 * 24)
		s.eyes[0].alive, s.eyes[1].alive = true, true
		s.Hours(24)
		s.want(ap, Withheld)
		s.Hours(7 * 24)
		s.want(ap, Retired)
	}},
	{"a stack splits behind a router, and the larger part is found by the daily message", splitBehindRouter(true)},
	{"a stack changes its master while somebody claims its address", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		s.pressed().Hours(3)
		other := s.addHost("other", stack.at[0], false)
		s.Hours(3)
		stack.mac = s.newMAC()
		s.start(stack)
		stack.engine = "engine-of-the-other-one" // the config names the one from before, so nothing goes out
		s.Hours(12 * 24)
		if g := s.of(stack); g.State == Retired || g.State == Read {
			s.t.Errorf("it's %q", g.State)
		}
		s.wantGot(other, loginV3.ID, 0, 0)
		s.leave(other)
		s.Hours(3)
		s.want(stack, Read)
	}},
	{"a firewall is back at its address while only an eye that sees no MACs is there", func(s *Scene) {
		a, b := s.gear("fw-a", "192.0.2.4"), s.gear("fw-b", "192.0.2.4")
		a.pair, b.pair, b.at = b, a, nil
		s.pressed().Hours(3)
		a.at, b.at = b.at, a.at
		s.Hours(3 * 24)
		s.eyes[0].alive = false // eye-1 reads it. eye-2 only hears an answer that isn't signed
		s.Hours(5)
		a.at, b.at = b.at, a.at
		s.Hours(9 * 24)
		if g := s.of(a); g.State == Retired {
			s.t.Error("it's retired, and answers there")
		}
	}},
	{"a stack changes its master while its eye is off, and an eye that may not read it sees the new MAC", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		s.addEye("eye-3", home, attachedNet, "192.0.2.249")
		s.do(LetIn{"eye-3", home}, true)
		s.pressed().Hours(3)
		s.eyes[0].alive = false
		stack.mac = s.newMAC()
		s.start(stack)
		stack.engine = "engine-of-the-other-one"
		s.Hours(12 * 24)
		if g := s.of(stack); g.State == Retired {
			s.t.Error("it's retired, and is running")
		}
	}},
	{"a switch is first read through a host that passes on, and then at its own address", func(s *Scene) {
		core, relay := s.gear("core", "192.0.2.1"), s.addHost("relay", at(home, "192.0.2.60"), true)
		relay.passesTo = core
		closed := Exclude{home, prefix("192.0.2.1/32")}
		s.do(closed, true)
		s.pressed().Hours(5)
		if g := s.want(core, Read); !slices.Contains(g.Questions, relay.at[0]) {
			s.t.Errorf("it's at %v, which it doesn't say itself, and nobody is asked", g.At)
		}
		s.do(Include{closed.Space, closed.CIDR, true}, true)
		s.Hours(30)
		if g := s.want(core, Read); g.At != core.at[0] {
			s.t.Errorf("it's still at %v", g.At)
		}
		s.counted(core, 1)
	}},
	{"a host passes our questions on, and keeps us from the switch itself", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		relay := s.addHost("relay", at(home, "192.0.2.60"), true)
		relay.passesTo = core
		core.lets = "nobody" // but it answers the relay
		s.Hours(30)
		if g := s.of(core); g.At != core.at[0] {
			s.t.Errorf("it's said to be at %v, which isn't in its signed table, and it's at %v", g.At, core.at[0])
		}
		s.alerted(AlertConflict, relay.at[0])
		core.lets = ""
		s.Hours(5)
		if g := s.want(core, Read); g.At != core.at[0] {
			s.t.Errorf("it's back, and still said to be at %v", g.At)
		}
	}},
	{"a member leaves its stack while nobody can look at the rest", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		s.eyes[0].alive = false // which reads it. eye-2 gets there, and may not take over by itself
		alone := s.gear("alone", "192.0.2.2")
		alone.made.Serials, alone.made.Ports = []string{"C"}, stack.made.Ports[5:]
		stack.made.Serials, stack.made.Ports = []string{"A", "B"}, stack.made.Ports[:5]
		s.Hours(5 * 24)
		s.want(alone, Read)
		s.eyes[0].alive = true
		s.Hours(5)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("the stack is %s, and was %s", g.ID, was)
		}
		s.different(stack, alone)
	}},
	{"a host passes our questions on to gear with an empty address table, and keeps us from it", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.hides = true
		s.pressed().Hours(5)
		relay := s.addHost("relay", at(home, "192.0.2.60"), true)
		relay.passesTo = core
		core.lets = "nobody"
		s.Hours(3 * 24)
		if g := s.of(core); g.At != core.at[0] || !slices.Contains(g.Questions, relay.at[0]) {
			s.t.Errorf("it's said to be at %v, with the questions %v", g.At, g.Questions)
		}
		core.lets = ""
		s.Hours(5)
		if g := s.want(core, Read); g.At != core.at[0] {
			s.t.Errorf("it's back, and said to be at %v", g.At)
		}
	}},
	{"a member leaves its stack while somebody claims the stack's address", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		other := s.addHost("other", stack.at[0], false)
		s.Hours(3)
		s.start(stack) // with another master, so the config names an engine that nobody is any more
		stack.engine = "engine-of-the-next-master"
		alone := s.gear("alone", "192.0.2.2")
		alone.made.Serials, alone.made.Ports = []string{"C"}, stack.made.Ports[5:]
		stack.made.Serials, stack.made.Ports = []string{"A", "B"}, stack.made.Ports[:5]
		s.Hours(5 * 24) // another engine answers at the old address, which isn't the same as nobody
		s.leave(other)
		s.Hours(5)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("the stack is %s, and was %s", g.ID, was)
		}
		s.want(alone, Read)
		s.different(stack, alone)
	}},
	{"a switch says something that can't be stored", func(s *Scene) {
		core, access, far := s.gear("core", "192.0.2.1"), s.gear("access", "192.0.2.2"), s.gear("third", "192.0.2.3")
		s.pressed().Hours(5)
		core.breaks = true
		for range 6 {
			s.Hours(5)
			s.want(access, Read)
			s.want(far, Read)
		}
		late := s.gear("late", "192.0.2.9")
		s.Hours(5)
		s.want(late, Read) // what's new is, too
		core.breaks = false
		s.Hours(3)
		s.want(core, Read)
		s.counted(core, 1)
	}},
	{"a switch behind a router, where nobody sees MAC addresses", func(s *Scene) {
		core := s.gear("core", "203.0.113.1")
		s.pressed().Hours(30)
		s.want(core, Read)
		s.counted(core, 1)
		late := s.gear("late", "203.0.113.2")
		s.Hours(30)
		s.want(late, Read)
	}},
	{"somebody excludes the address that a switch is read at, and it has another one", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.at = append(core.at, at(home, "192.0.2.40"))
		s.pressed().Hours(5)
		s.want(core, Read)
		read := s.of(core).At
		s.do(Exclude{home, netip.PrefixFrom(read.IP, 32)}, true)
		before := s.got(core, loginV3.ID)
		s.Hours(30)
		s.wantGot(core, loginV3.ID, before, before)
		other := core.at[0]
		if other == read {
			other = core.at[1]
		}
		s.do(PressOne{Shown: s.sees(other)}, true)
		s.Hours(5)
		if g := s.want(core, Read); g.At != other {
			s.t.Errorf("somebody has pressed for %v, and it's at %v", other, g.At)
		}
		s.counted(core, 1)
	}},
	{"access points change places while their network is excluded", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		a.newID, b.newID = true, true
		s.pressed().Hours(5)
		closed := Exclude{home, prefix("192.0.2.16/28")}
		s.do(closed, true)
		s.Hours(2)
		s.start(a)
		s.start(b)
		s.move(a, at(home, "192.0.2.21"))
		s.move(b, at(home, "192.0.2.20"))
		s.Hours(5)
		s.do(Include{closed.Space, closed.CIDR, true}, true)
		s.Hours(5) // and not only a day later
		for _, x := range []*box{a, b} {
			if g := s.want(x, Read); g.At != x.at[0] {
				s.t.Errorf("%s is said to be at %v, and is at %v", x.name, g.At, x.at[0])
			}
		}
		s.different(a, b)
	}},
	{"something new is at an address that somebody has left out before its MAC address was known", func(s *Scene) {
		first := s.gear("first", "203.0.113.1") // nobody sees MAC addresses there
		s.Hours(2)
		s.do(PressNetwork{ID: "r", LeftOut: []Shown{s.sees(first.at[0])}}, true)
		s.Hours(3)
		s.leave(first)
		next := s.gear("next", "203.0.113.1")
		s.Hours(30)
		s.wantGot(next, loginV3.ID, 0, 0) // until somebody says otherwise
		s.press(next, "", true)
		s.Hours(5)
		s.want(next, Read)
	}},
	{"an access point moves away, and two others fight over its old address", func(s *Scene) {
		ap := s.gear("ap", "192.0.2.20")
		ap.newID = true
		s.pressed().Hours(5)
		s.start(ap)
		s.move(ap, at(home, "192.0.2.21"))
		s.Hours(5)
		s.want(ap, Read)
		one, two := s.addHost("one", at(home, "192.0.2.20"), true), s.addHost("two", at(home, "192.0.2.20"), false)
		s.Hours(10)
		s.wantGot(one, loginV3.ID, 0, 0) // that somebody has signed here before says nothing about them
		s.wantGot(two, loginV3.ID, 0, 0)
	}},
	{"a switch is excluded, and a host passes our questions on to it", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.hides = true // so it can't say that the host's address isn't its own
		s.pressed().Hours(5)
		s.do(Exclude{home, prefix("192.0.2.1/32")}, true)
		relay := s.addHost("relay", at(home, "192.0.2.60"), true)
		relay.passesTo = core
		s.Hours(5 * 24)
		s.wantGot(relay, loginV3.ID, 1, 2) // until it's known who that is
		if g := s.of(core); g.At != core.at[0] || !slices.Contains(g.Questions, relay.at[0]) {
			s.t.Errorf("it's said to be at %v, with the questions %v", g.At, g.Questions)
		}
	}},
	{"access points change places twice, and then one is gone", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		for range 2 {
			a.at, b.at = b.at, a.at
			a.changed, a.moved, b.changed, b.moved = s.Now, s.Now, s.Now, s.Now
			s.Hours(10)
		}
		s.want(a, Read)
		s.leave(a)
		s.move(b, at(home, "192.0.2.20")) // where a was. They don't take turns there, though it has looked like that
		s.Hours(9 * 24)
		s.want(b, Read)
		s.want(a, Retired)
	}},
	{"ten switches are found, and one of them always fails", func(s *Scene) {
		var all []*box
		for i := range 10 {
			name := "switch-" + string(rune('a'+i))
			if i == 3 {
				name = AlwaysFails // neither the first nor the last that's looked at
			}
			all = append(all, s.gear(name, "192.0.2.1"+string(rune('0'+i))))
		}
		all[3].breaks = true
		s.pressed().Hours(5)
		for range 5 {
			for i, b := range all {
				if i != 3 {
					s.want(b, Read)
				}
			}
			s.Hours(5)
		}
		// What's new later, what moves and what's excluded goes its way, too.
		late := s.gear("late", "192.0.2.40")
		s.move(all[7], at(home, "192.0.2.41"))
		s.do(Exclude{home, prefix("192.0.2.12/32")}, true)
		s.Hours(5)
		s.want(late, Read)
		if g := s.want(all[7], Read); g.At != all[7].at[0] {
			s.t.Errorf("it's at %v, and said to be at %v", all[7].at[0], g.At)
		}
		s.want(all[2], Withheld)
	}},
	{"a copy of a running switch, with the same engine, that answers after it", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(core).ID
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		copied.engine, copied.boots, copied.started = core.engine, core.boots, core.started
		s.Hours(5 * 24)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's %s at %v, with the questions %v", g.ID, g.At, g.Questions)
		}
		s.alerted(AlertConflict, copied.at[0])
		s.counted(core, 1)
		s.counted(copied, 0) // nothing of it is in anybody's history
	}},
	{"a copy of a running switch, with the same engine, that answers before it", func(s *Scene) {
		core := s.gear("core", "192.0.2.9")
		s.pressed().Hours(5)
		was := s.of(core).ID
		copied := s.gear("copy", "192.0.2.1")
		copied.copies, copied.made = core, core.made
		copied.engine, copied.boots, copied.started = core.engine, core.boots, core.started
		s.Hours(5 * 24)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's %s at %v, with the questions %v", g.ID, g.At, g.Questions)
		}
		s.alerted(AlertConflict, copied.at[0])
		s.counted(core, 1)
		s.counted(copied, 0) // nothing of it is in anybody's history
	}},
	{"a copy of a running switch, with another engine, that answers after it", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(core).ID
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		s.Hours(5 * 24)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's %s at %v, with the questions %v", g.ID, g.At, g.Questions)
		}
		s.alerted(AlertConflict, copied.at[0])
		s.counted(core, 1)
		s.counted(copied, 0) // nothing of it is in anybody's history
	}},
	{"a copy of a running switch, with another engine, that answers before it", func(s *Scene) {
		core := s.gear("core", "192.0.2.9")
		s.pressed().Hours(5)
		was := s.of(core).ID
		copied := s.gear("copy", "192.0.2.1")
		copied.copies, copied.made = core, core.made
		s.Hours(5 * 24)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's %s at %v, with the questions %v", g.ID, g.At, g.Questions)
		}
		s.alerted(AlertConflict, copied.at[0])
		s.counted(core, 1)
		s.counted(copied, 0) // nothing of it is in anybody's history
	}},
	{"a switch really moves, and its old address is silent", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(core).ID
		core.on = false
		s.Hour()
		s.start(core)
		s.move(core, at(home, "192.0.2.9"))
		s.Hours(5)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] || len(g.Questions) > 0 {
			s.t.Errorf("it was %s, and is %s at %v with the questions %v", was, g.ID, g.At, g.Questions)
		}
		s.alerted(AlertMoved, core.at[0])
	}},
	{"twenty hosts answer the first question and not the second, and a new switch waits behind them", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		for i := range 20 {
			s.addHost("mute-"+string(rune('a'+i)), at(home, "192.0.2."+strconv.Itoa(20+i)), true).mute = true
		}
		late := s.gear("late", "192.0.2.90")
		s.Hours(8)
		s.want(late, Read)
		s.want(core, Read)
		s.Hours(48) // and they don't get in the way of the next one, either
		next := s.gear("next", "192.0.2.91")
		s.Hours(8)
		s.want(next, Read)
	}},
	{"a switch was silent for a while, its address is excluded, and days later a copy of it turns up", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		core.on = false
		s.Hours(3)
		s.do(Exclude{home, prefix("192.0.2.1/32")}, true)
		core.on = true
		s.Hours(48)
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		s.Hours(48)
		if g := s.of(core); g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's said to be at %v, with the questions %v: nobody has looked since it was silent", g.At, g.Questions)
		}
		s.counted(copied, 0)
	}},
	{"an access point gets another address, and its old one goes to a printer that turns down the login", func(s *Scene) {
		ap := s.gear("ap", "192.0.2.20")
		ap.newID = true
		s.pressed().Hours(5)
		was := s.of(ap).ID
		s.start(ap)
		s.move(ap, at(home, "192.0.2.21"))
		s.addHost("printer", at(home, "192.0.2.20"), false)
		s.Hours(8) // and nobody is asked
		if g := s.want(ap, Read); g.ID != was || g.At != ap.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
	}},
	{"an access point is off, a printer that nobody knows gets its address at once, and it comes back at another one", func(s *Scene) {
		printerComes(s, 0)
	}},
	{"an access point is off, a printer that nobody knows gets its address after three hours, and it comes back at another one", func(s *Scene) {
		printerComes(s, 3)
	}},
	{"somebody copies a running switch and takes its address as well", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		s.addHost("other", core.at[0], false) // so that another MAC address is there. But core's is, too
		s.Hours(5 * 24)
		if g := s.of(core); g.At != core.at[0] {
			s.t.Errorf("it's said to be at %v, and is at %v", g.At, core.at[0])
		}
		s.counted(copied, 0)
	}},
	{"a stack has a new master and so a new MAC address, its eye is off, and a copy turns up", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		s.addEye("eye-3", home, attachedNet, "192.0.2.249") // which sees MAC addresses, and may not read
		s.do(LetIn{"eye-3", home}, true)
		s.pressed().Hours(5)
		s.eyes[0].alive = false
		stack.mac = s.newMAC()
		s.start(stack)
		stack.engine = "engine-of-the-next-master"
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = stack, stack.made
		s.Hours(48)
		if g := s.of(stack); g.At != stack.at[0] {
			s.t.Errorf("it's said to be at %v, and is at %v", g.At, stack.at[0])
		}
		s.counted(copied, 0)
	}},
	{"six hosts turn down the login, and stay", func(s *Scene) {
		s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		for i := range 6 {
			s.addHost("fake-"+string(rune('a'+i)), at(home, "192.0.2."+strconv.Itoa(20+i)), true)
		}
		s.Hours(10 * 24) // whatever is tried on them again in all that time
		late := s.gear("late", "192.0.2.90")
		s.Hours(8)
		s.want(late, Read) // they can't keep the login paused for good
	}},
	{"a switch moves, and only its MAC address says that it's gear", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "192.0.2.1") // later, so nobody has ticked it
		s.Hours(5)
		was := s.of(core).ID
		core.marked, core.strong = false, false // no LLDP, no CDP, and nobody has worked out yet what's at the new address
		s.move(core, at(home, "192.0.2.9"))
		s.Hours(5)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
		s.alerted(AlertMoved, core.at[0])
	}},
	{"somebody shows the MAC address of a running switch at another address", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "192.0.2.1") // later, so nobody has ticked it
		s.Hours(5)
		was := s.of(core).ID
		copies := s.addHost("copies", at(home, "192.0.2.9"), false)
		copies.mac, copies.engine = core.mac, core.engine
		s.Hours(48)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s at %v, and is %s at %v", was, core.at[0], g.ID, g.At)
		}
		s.wantGot(copies, loginV3.ID, 0, 3) // what it gets is enough to guess from, and more of it makes that no worse
		s.counted(core, 1)
		if slices.Contains(s.sys.Alerts(), Alert{AlertMoved, copies.at[0]}) {
			s.t.Error("it's said to have moved")
		}
	}},
	{"a switch has one MAC address at two addresses, and nothing else says that it's gear", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "192.0.2.1") // later, so nobody has ticked it
		s.Hours(5)
		was := s.of(core)
		core.marked, core.strong = false, false
		core.at = append(core.at, at(home, "192.0.2.40"))
		s.Hours(48)
		if g := s.want(core, Read); g.ID != was.ID || g.At != was.At {
			s.t.Errorf("it was %s at %v, and is %s at %v", was.ID, was.At, g.ID, g.At)
		}
		s.counted(core, 1)
		if slices.Contains(s.sys.Alerts(), Alert{AlertMoved, core.at[1]}) {
			s.t.Error("it's said to have moved")
		}
	}},
	{"a host shows a switch's MAC address at thirty addresses", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "192.0.2.1") // later, so nobody has ticked it
		s.Hours(5)
		was := s.of(core).ID
		for i := range 30 {
			x := s.addHost("copy-"+strconv.Itoa(i), at(home, "192.0.2."+strconv.Itoa(20+i)), false)
			x.mac = core.mac
		}
		late := s.gear("late", "192.0.2.90")
		s.Hours(6)
		s.want(late, Read)
		s.Hours(42)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s at %v, and is %s at %v", was, core.at[0], g.ID, g.At)
		}
		s.counted(core, 1)
	}},
	{"a host shows a switch's MAC address at three addresses, and they're in the list", func(s *Scene) { // with many, it could be a router that answers for others
		s.pressed()
		core := s.gear("core", "192.0.2.1")
		s.Hours(5)
		was := s.of(core).ID
		for i := range 3 {
			s.addHost("copy-"+strconv.Itoa(i), at(home, "192.0.2."+strconv.Itoa(20+i)), false).mac = core.mac
		}
		s.Hours(30)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s at %v, and is %s at %v", was, core.at[0], g.ID, g.At)
		}
		for i := range 3 {
			if p := at(home, "192.0.2."+strconv.Itoa(20+i)); !slices.ContainsFunc(s.sys.Gear(), func(g Gear) bool { return g.At == p && g.State != Read && g.Why != "" }) {
				s.t.Errorf("nobody can see in the list that somebody is at %v", p) // it would be hidden behind the switch
			}
		}
	}},
	{"somebody shows a switch's MAC address while the login is paused", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "192.0.2.1") // later, so nobody has ticked it
		s.Hours(5)
		for i := range 10 {
			s.addHost("refuses-"+strconv.Itoa(i), at(home, "192.0.2."+strconv.Itoa(20+i)), true)
		}
		s.Hours(3) // the second five pause it for four hours
		copies := s.addHost("copies", at(home, "192.0.2.9"), false)
		copies.mac = core.mac
		s.Hour()
		s.wantGot(copies, loginV3.ID, 0, 0)
		s.want(core, Read)
	}},
	{"a login gets a new passphrase while twenty switches are read", func(s *Scene) {
		s.pressed()
		var all []*box
		for i := range 20 {
			ip := "192.0.2." + strconv.Itoa(20+i)
			if i%2 == 0 {
				ip = "203.0.113." + strconv.Itoa(20+i) // nobody sees MAC addresses there
			}
			all = append(all, s.gear("switch-"+strconv.Itoa(i), ip))
		}
		s.Hours(12)
		was := map[*box]string{}
		for i, b := range all {
			was[b] = s.want(b, Read).ID
			b.marked, b.strong = false, false // nothing says any more that it's gear, but that it's read
			if i%4 < 2 {
				b.engine += "-2" // some makers derive it anew
			}
		}
		s.reenters(loginV3.ID)
		for _, b := range all[:15] {
			b.secret = s.secretsNow()
		}
		s.Hours(3)
		for _, b := range all[15:] {
			b.secret = s.secretsNow() // somebody gets to these later
		}
		s.Hours(3) // and nobody has ticked anything
		for _, b := range all {
			if g := s.want(b, Read); g.ID != was[b] {
				s.t.Errorf("%s was %s, and is %s", b.name, was[b], g.ID)
			}
			s.counted(b, 1)
		}
	}},
	{"a switch is off for two hours while a copy of it waits, and its tables come late", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(core).ID
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		copied.engine, copied.boots, copied.started = core.engine, core.boots, core.started
		s.Hours(8)
		for _, engine := range []string{core.engine, "engine-core-2"} {
			core.on = false
			s.Hours(2)
			s.start(core)
			core.engine, core.lacks = engine, true
			s.Hour()
			core.lacks = false
			s.Hours(8)
			if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
				s.t.Errorf("it was %s at %v, and is %s at %v", was, core.at[0], g.ID, g.At)
			}
			s.counted(core, 1)
			s.counted(copied, 0)
		}
	}},
	{"a switch is read at an address that it doesn't list, and a copy lists its own", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		core.lists = []netip.Addr{netip.MustParseAddr("10.0.0.1")}
		s.pressed().Hours(5)
		was := s.of(core).ID
		core.on = false
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = core, core.made
		s.Hours(6)
		if g := s.of(core); g.ID != was || g.At != core.at[0] || !slices.Contains(g.Questions, copied.at[0]) {
			s.t.Errorf("it's %s at %v, with the questions %v", g.ID, g.At, g.Questions)
		}
		s.start(core)
		s.Hours(6)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s at %v, and is %s at %v", was, core.at[0], g.ID, g.At)
		}
		s.counted(copied, 0)
	}},
	{"the only eye of a network is replaced by another one", func(s *Scene) {
		var all []*box
		for i := range 8 {
			all = append(all, s.gear("switch-"+strconv.Itoa(i), "203.0.113."+strconv.Itoa(20+i)))
		}
		s.pressed().Hours(5)
		s.eye("eye-2").alive = false
		s.addEye("eye-9", home, prefix("198.51.100.0/24"), "198.51.100.251", attachedNet, routedNet)
		s.do(ShutOut{"eye-2"}, true)
		s.do(LetIn{"eye-9", home}, true)
		s.do(NameNetwork{"r", home, routedNet, []Login{loginV3, loginV2C}, []string{"eye-9"}, true}, true)
		s.Hours(2) // within the hour, but it can be at the end of one
		for _, b := range all {
			if g := s.want(b, Read); g.Eye != "eye-9" {
				s.t.Errorf("%s is read by %q", b.name, g.Eye)
			}
			s.counted(b, 1)
		}
	}},
	{"what was set by hand is given to the network", func(s *Scene) {
		s.pressed()
		b := s.gear("by-hand", "192.0.2.33")
		b.marked, b.strong, b.knows["its-own"] = false, false, true
		s.do(SetByHand{At: b.at[0], Port: 161, Eye: "eye-1", Login: Login{ID: "its-own"}, Password: true}, true)
		s.Hours(5)
		was := s.want(b, Read)
		for i := range 10 {
			s.addHost("refuses-"+strconv.Itoa(i), at(home, "192.0.2."+strconv.Itoa(50+i)), true)
		}
		s.Hours(3)                                 // the login is paused, and not for this one: it has signed
		s.do(GiveToNetwork{s.sees(b.at[0])}, true) // one press
		s.Hours(2)
		if s.got(b, loginV3.ID) == 0 {
			s.t.Error("it has to wait for the end of a pause")
		}
		own := s.got(b, "its-own")
		s.Hours(5)
		if s.got(b, "its-own") > own {
			s.t.Error("it's still read with its own login")
		}
		if g := s.want(b, Read); g.ID != was.ID || len(g.History) <= len(was.History) || !slices.Equal(g.History[:len(was.History)], was.History) {
			s.t.Errorf("it was %s, and is %s", was.ID, g.ID)
		}
		if s.got(b, loginV3.ID) == 0 {
			s.t.Error("it isn't read with the network's login")
		}
		s.counted(b, 1)
	}},
	{"what was set by hand is given to the network, and turns down its login", func(s *Scene) {
		s.pressed()
		b := s.add("by-hand", 8, []Place{at(home, "192.0.2.33")}, "its-own")
		b.marked, b.strong = false, false
		s.do(SetByHand{At: b.at[0], Port: 161, Eye: "eye-1", Login: Login{ID: "its-own"}, Password: true}, true)
		s.Hours(5)
		was := s.want(b, Read).ID
		s.do(GiveToNetwork{s.sees(b.at[0])}, true)
		for range 30 {
			own := s.got(b, "its-own")
			s.Hour()
			if g := s.want(b, Read); g.ID != was || s.got(b, "its-own") != own+1 {
				s.t.Errorf("there's a gap: it was %s, and is %s", was, g.ID)
			}
		}
		s.wantGot(b, loginV3.ID, 1, 1)
		s.alerted(AlertStays, b.at[0])
		s.counted(b, 1)
	}},
	{"a switch moves where nobody sees MAC addresses, and only its engine ID is known", func(s *Scene) {
		s.pressed()
		core := s.gear("core", "203.0.113.1") // later, so nobody has ticked it
		s.Hours(5)
		was, got := s.want(core, Read), s.got(core, loginV3.ID)
		core.marked, core.strong = false, false
		s.move(core, at(home, "203.0.113.9"))
		s.Hours(30)
		s.wantGot(core, loginV3.ID, got, got) // an engine ID can be copied
		if !slices.ContainsFunc(s.sys.Gear(), func(g Gear) bool {
			return g.At == core.at[0] && g.State == Waits && strings.Contains(g.Why, was.Name)
		}) {
			s.t.Error("nobody can see that it may be here")
		}
		if g := s.want(core, Unreachable); !strings.Contains(g.Why, core.at[0].IP.String()) {
			s.t.Errorf("it doesn't say where it may be: %s", g.Why)
		}
		s.press(core, "", true)
		s.Hours(5)
		if g := s.want(core, Read); g.ID != was.ID || g.At != core.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was.ID, g.ID, g.At)
		}
	}},
	{"a stack with one MAC address on all ports has a new master, and then a member leaves it", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(3)
		was := s.of(stack).ID
		stack.mac, stack.engine = s.newMAC(), "engine-of-the-other-one"
		s.start(stack)
		s.Hours(5)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it's %s now, and was %s", g.ID, was)
		}
		alone := s.gear("alone", "192.0.2.2")
		alone.made.Serials, alone.oneMAC, stack.made.Serials = []string{"C"}, true, []string{"A", "B"}
		s.Hours(5)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it's %s now, and was %s", g.ID, was)
		}
		s.want(alone, Read)
		s.different(stack, alone)
	}},
	{"a member takes over the address of a switch that was in its stack, with a MAC address of its own", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B"}, true
		s.pressed().Hours(3)
		was := s.of(stack).ID
		stack.on = false
		s.Hours(3)
		alone := s.gear("alone", "192.0.2.9")
		alone.made.Serials, alone.oneMAC = []string{"B"}, true
		s.Hours(36)
		for _, g := range s.sys.Gear() { // one number, and none of its MAC addresses. It can wait, or be a new one
			if g.ID == was && g.At == alone.at[0] {
				s.t.Errorf("one member has the history of the whole stack, %s", was)
			}
		}
		s.start(stack)
		stack.made.Serials = []string{"A"}
		s.Hours(60) // by then, everything has been looked for
		s.want(alone, Read)
		s.different(stack, alone)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it's %s now, and was %s", g.ID, was)
		}
	}},
	{"gear without serial numbers and with few MAC addresses restarts, moves and is replaced", func(s *Scene) {
		ap := s.gear("ap", "192.0.2.20")
		ap.made.Serials, ap.made.Ports, ap.newID = []string{}, ap.made.Ports[:2], true
		s.pressed().Hours(3)
		was := s.of(ap).ID
		s.start(ap)
		s.Hours(3)
		s.start(ap)
		s.move(ap, at(home, "192.0.2.21"))
		s.Hours(5)
		if g := s.want(ap, Read); g.ID != was || g.At != ap.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
		s.leave(ap)
		other := s.gear("other", "192.0.2.21")
		other.made.Serials, other.made.Ports = []string{}, other.made.Ports[:2]
		s.Hours(5)
		s.want(other, Read)
		s.different(ap, other)
	}},
	{"gear that says nothing about itself is only known by its address", func(s *Scene) {
		x := s.gear("x", "192.0.2.20")
		x.blank = true
		s.pressed().Hours(3)
		was := s.of(x).ID
		s.start(x)
		s.Hours(5)
		if g := s.want(x, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.start(x)
		s.move(x, at(home, "192.0.2.21"))
		s.Hours(5)
		for _, g := range s.sys.Gear() {
			if g.ID == was && g.At != at(home, "192.0.2.20") {
				s.t.Error("it's said to have moved, and nothing says that it's the same")
			}
		}
	}},
	{"a stack restarts, and its members come up one after the other", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was := s.of(stack).ID
		for range 3 {
			s.start(stack)
			s.Hours(4)
			if g := s.want(stack, Read); g.ID != was || g.State != Read {
				s.t.Errorf("it was %s, and is %s", was, g.ID)
			}
		}
		s.counted(stack, 1)
	}},
	{"a second switch shares an extender with one that's running", func(s *Scene) {
		a := s.gear("a", "192.0.2.1")
		var extender []identity.MAC
		for range 48 {
			extender = append(extender, s.newMAC())
		}
		a.made.Serials, a.made.Ports = append(a.made.Serials, "extender"), append(a.made.Ports, extender...)
		s.pressed().Hours(5)
		b := s.gear("b", "192.0.2.2")
		b.made.Serials, b.made.Ports = append(b.made.Serials, "extender"), append(b.made.Ports, extender...)
		s.Hours(2) // it doesn't have to wait
		s.want(b, Read)
		s.Hours(5)
		s.want(a, Read)
		s.different(a, b)
	}},
	{"a switch is taken away, and its name and its address are free after a week", func(s *Scene) {
		core, other := s.gear("core", "192.0.2.1"), s.gear("other", "192.0.2.2")
		s.pressed().Hours(5)
		was, its := s.of(core), s.of(other)
		s.leave(core)
		s.Hours(6 * 24)
		s.want(core, Unreachable)
		s.do(Rename{its.ID, was.Name}, false)
		s.Hours(3 * 24)
		if g := s.want(core, Retired); len(g.History) < len(was.History) {
			s.t.Error("its history is gone")
		}
		for _, e := range s.eyes {
			for _, t := range s.sys.Config(e.id) {
				if t.At == at(home, "192.0.2.1") {
					s.t.Errorf("%s still has a login for its address", e.id)
				}
			}
		}
		s.do(Rename{its.ID, was.Name}, true)
		next := s.gear("next", "192.0.2.1")
		s.Hours(30)
		s.want(next, Read)
		s.different(core, next)
	}},
	{"a switch is taken away, and for three days nobody can look", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		s.leave(core)
		s.Hours(4 * 24)
		s.eyes[0].alive, s.eyes[1].alive = false, false
		s.Hours(3 * 24)
		s.eyes[0].alive, s.eyes[1].alive = true, true
		s.Hours(24) // that's day 8, and only on five anybody has looked
		s.want(core, Unreachable)
		s.Hours(3 * 24)
		s.want(core, Retired)
	}},
	{"a spare comes back somewhere else, and its name was given away", func(s *Scene) {
		spare, other := s.gear("spare", "192.0.2.1"), s.gear("other", "192.0.2.2")
		s.pressed().Hours(5)
		s.do(Rename{s.of(spare).ID, "upstairs"}, true)
		was := s.of(spare)
		spare.on = false
		s.Hours(9 * 24)
		s.want(spare, Retired)
		s.do(Rename{s.of(other).ID, was.Name}, true)
		spare.marked, spare.strong = false, false // only its MAC address says what it is
		s.start(spare)
		s.move(spare, at(home, "192.0.2.9"))
		s.Hours(6)
		if g := s.want(spare, Read); g.ID != was.ID || g.Name == was.Name || g.At != spare.at[0] || len(g.History) <= len(was.History) {
			s.t.Errorf("it was %s (%s), and is %s (%s) at %v", was.ID, was.Name, g.ID, g.Name, g.At)
		}
		s.counted(spare, 1)
	}},
	{"somebody shows the MAC address of a switch that's retired", func(s *Scene) {
		spare := s.gear("spare", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(spare).ID
		spare.on = false
		s.Hours(9 * 24)
		copies := s.addHost("copies", at(home, "192.0.2.9"), false)
		copies.mac = spare.mac
		s.Hours(30)
		s.want(spare, Retired)
		s.wantGot(copies, loginV3.ID, 0, 2) // one a day
		s.start(spare)
		s.Hours(30)
		if g := s.want(spare, Read); g.ID != was || g.At != spare.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
	}},
	{"a switch lets in only another eye from now on, and somebody hands it over", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.want(core, Read)
		if was.Eye != "eye-1" {
			s.t.Fatalf("it's read by %s, and eye-1 is attached", was.Eye)
		}
		core.lets = "eye-2"
		s.Hours(4)
		s.want(core, Unreachable)
		s.alerted(AlertHandOver, core.at[0])
		its := Task{Gear: was.ID, At: core.at[0], Port: 161, Login: loginV3.ID}
		s.do(HandOver{was.ID, "eye-2"}, true)
		n := s.late("eye-1", its, core)
		s.Hours(2)
		g := s.want(core, Read)
		if g.ID != was.ID || g.Eye != "eye-2" {
			s.t.Errorf("it was %s, and is %s, read by %s", was.ID, g.ID, g.Eye)
		}
		if slices.Contains(g.History, n) {
			s.t.Error("what the old eye said after that counts")
		}
		s.counted(core, 1)
	}},
	{"a switch is gone, and what's at its address now has everything of another one", func(s *Scene) {
		core, other := s.gear("core", "192.0.2.1"), s.gear("other", "192.0.2.5")
		s.pressed().Hours(5)
		s.leave(core)
		copied := s.gear("copy", "192.0.2.1")
		copied.copies, copied.made = other, other.made
		s.Hours(10 * 24)
		s.want(core, Retired) // whoever that is, it isn't this one
		s.want(other, Read)
		s.counted(copied, 0)
	}},
	{"a switch is taken away, and then its network gets another eye", func(s *Scene) {
		core := s.gear("core", "203.0.113.1")
		s.pressed().Hours(5)
		s.leave(core)
		s.Hours(4 * 24)
		s.eye("eye-2").alive = false
		s.addEye("eye-9", home, prefix("198.51.100.0/24"), "198.51.100.251", attachedNet, routedNet)
		s.do(ShutOut{"eye-2"}, true)
		s.do(LetIn{"eye-9", home}, true)
		s.do(NameNetwork{"r", home, routedNet, []Login{loginV3, loginV2C}, []string{"eye-9"}, true}, true)
		s.Hours(24)
		s.want(core, Unreachable)
		s.Hours(4 * 24)
		s.want(core, Retired) // the days of both count
	}},
	{"what was set by hand is gone for ten days, and comes back", func(s *Scene) {
		s.pressed()
		b := s.add("by-hand", 8, []Place{at(home, "192.0.2.33")}, "its-own")
		s.do(SetByHand{At: b.at[0], Port: 10161, Eye: "eye-1", Login: Login{ID: "its-own"}, Password: true}, true)
		s.Hours(5)
		was := s.want(b, Read)
		b.on = false
		s.Hours(9 * 24)
		s.want(b, Retired)
		asked := 0
		for range 48 {
			s.Hour()
			for _, t := range s.sys.Config("eye-1") {
				if t.At == b.at[0] {
					asked++
				}
			}
		}
		if asked < 1 || asked > 3 {
			s.t.Errorf("its address is asked %d times in two days, and once a day is enough", asked)
		}
		s.start(b)
		s.Hours(25)
		if g := s.want(b, Read); g.ID != was.ID || len(g.History) <= len(was.History) {
			s.t.Errorf("it was %s, and is %s", was.ID, g.ID)
		}
		s.counted(b, 1)
	}},
	{"what was set by hand is gone, and a printer has its address", func(s *Scene) {
		s.pressed()
		b := s.add("by-hand", 8, []Place{at(home, "192.0.2.33")}, "its-own")
		b.marked, b.strong = false, false
		s.do(SetByHand{At: b.at[0], Port: 161, Eye: "eye-1", Login: Login{ID: "its-own"}, Password: true}, true)
		s.Hours(5)
		was := s.want(b, Read).ID
		b.on = false
		s.Hours(9 * 24)
		s.want(b, Retired)
		printer := s.addHost("printer", b.at[0], false)
		s.Hours(3 * 24)
		s.wantGot(printer, "its-own", 0, 0)
		s.wantGot(printer, loginV3.ID, 0, 0)
		s.want(b, Retired)
		s.leave(printer)
		s.start(b)
		s.Hours(25)
		if g := s.want(b, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
	}},
	{"a stack moves, and an hour later it has a new master and another chassis", movesAndChanges(false)},
	{"a stack moves, and an hour later it has a new master and another chassis, and a neighbor names it", movesAndChanges(true)},
	{"the master of a stack of two fails, and the other one goes on with a MAC address of its own", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B"}, true
		s.pressed().Hours(5)
		was := s.of(stack).ID
		stack.made.Serials, stack.mac, stack.engine = []string{"B"}, s.newMAC(), "engine-of-the-other-one"
		s.start(stack)
		s.Hours(6)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.counted(stack, 1)
	}},
	{"two of a stack of three fail", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(5)
		was := s.of(stack).ID
		stack.made.Serials, stack.mac, stack.engine = []string{"C"}, s.newMAC(), "engine-of-the-last-one"
		s.start(stack)
		s.Hours(3 * 24) // the other two could have been somewhere else
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.counted(stack, 1)
	}},
	{"a stack splits, and somebody shows its MAC address and never signs", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(5)
		was, old := s.of(stack).ID, stack.mac
		stack.made.Serials, stack.mac, stack.engine = []string{"C"}, s.newMAC(), "engine-of-the-small-one"
		s.start(stack)
		shows := s.addHost("shows", at(home, "192.0.2.9"), false)
		shows.mac, shows.engine = old, "" // it doesn't even answer the first question
		s.Hours(2*24 + 6)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.counted(stack, 1)
	}},
	{"a stack splits, and somebody shows its MAC address and turns down the login", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(5)
		was, old := s.of(stack).ID, stack.mac
		stack.made.Serials, stack.mac, stack.engine = []string{"C"}, s.newMAC(), "engine-of-the-small-one"
		s.start(stack)
		s.addHost("shows", at(home, "192.0.2.9"), false).mac = old
		s.Hours(2*24 + 6)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.counted(stack, 1)
	}},
	{"after a power cut, the members of a stack of four come up one after the other", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C", "D"}, true
		s.pressed().Hours(5)
		was, own := s.of(stack).ID, stack.mac
		stack.on = false
		s.Hours(2)
		s.start(stack)
		stack.made.Serials, stack.mac = []string{"D", "A", "B", "C"}, s.newMAC() // the last one is up first
		s.Hour()
		stack.mac = own
		s.Hours(5)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.counted(stack, 1)
	}},
	{"a switch with a chassis of a known stack says each time that it has just started", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(5)
		was := s.of(stack).ID
		odd := s.gear("odd", "192.0.2.9")
		odd.made.Serials, odd.oneMAC, odd.restless = []string{"C"}, true, true // an extender that both have, or a copied number
		s.Hours(8)
		s.want(odd, Read)
		s.different(stack, odd)
		if g := s.want(stack, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
	}},
	{"a switch has moved, and its eye still reads another one at the old address under its name", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.want(core, Read)
		its := Task{Gear: was.ID, At: core.at[0], Port: 161, Login: loginV3.ID}
		core.on = false
		s.Hour()
		s.start(core)
		s.move(core, at(home, "192.0.2.2"))
		s.Hours(6)
		if g := s.want(core, Read); g.At != core.at[0] {
			s.t.Fatalf("it's said to be at %v", g.At)
		}
		other := s.gear("other", "192.0.2.1")
		n := s.late(was.Eye, its, other) // before the eye had its new config
		s.Hours(5)
		g := s.want(core, Read)
		if g.ID != was.ID || g.At != core.at[0] || slices.Contains(g.History, n) {
			s.t.Errorf("it was %s, and is %s at %v", was.ID, g.ID, g.At)
		}
		s.different(core, other)
		s.want(other, Read)
	}},
	{"the eyes of a network are exchanged in one save, and what's new after that needs no press", func(s *Scene) {
		core := s.gear("core", "203.0.113.1")
		s.pressed().Hours(5)
		was := s.want(core, Read).ID
		s.addEye("eye-9", home, prefix("198.51.100.0/24"), "198.51.100.251", attachedNet, routedNet)
		s.do(LetIn{"eye-9", home}, true)
		s.do(NameNetwork{"r", home, routedNet, []Login{loginV3, loginV2C}, []string{"eye-9"}, true}, true)
		late := s.gear("late", "203.0.113.2")
		s.Hours(30) // nobody sees MAC addresses there, so the daily message finds it
		if g := s.want(core, Read); g.ID != was || g.Eye != "eye-9" {
			s.t.Errorf("it was %s, and is %s, read by %s", was, g.ID, g.Eye)
		}
		s.want(late, Read)
	}},
	{"what was given to the network is set by hand again before that has worked", func(s *Scene) {
		s.pressed()
		b := s.add("by-hand", 8, []Place{at(home, "192.0.2.33")}, "its-own", "its-second")
		b.marked, b.strong, b.mute = false, false, false
		s.do(SetByHand{At: b.at[0], Port: 161, Eye: "eye-1", Login: Login{ID: "its-own"}, Password: true}, true)
		s.Hours(5)
		was := s.want(b, Read).ID
		s.do(GiveToNetwork{s.sees(b.at[0])}, true)
		s.do(SetByHand{At: b.at[0], Port: 161, Eye: "eye-1", Login: Login{ID: "its-second"}, Password: true}, true)
		s.Hours(6)
		if g := s.want(b, Read); g.ID != was {
			s.t.Errorf("it was %s, and is %s", was, g.ID)
		}
		s.wantGot(b, loginV3.ID, 0, 0) // whoever has set it last has said how it's read
		if s.got(b, "its-second") < 5 {
			s.t.Error("it isn't read with the login that was set last")
		}
		s.counted(b, 1)
	}},
	{"a copy stays doubtful, whatever changes about the stack that it's a copy of", func(s *Scene) {
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C"}, true
		s.pressed().Hours(5)
		was := s.of(stack).ID
		copied := s.gear("copy", "192.0.2.9")
		copied.copies, copied.made = stack, stack.made
		s.Hours(12)
		stack.mac, stack.engine = s.newMAC(), "engine-of-the-other-one" // a new master
		s.start(stack)
		s.Hours(24)
		stack.made.Serials = []string{"A", "B", "D"} // and another chassis
		s.start(stack)
		s.Hours(48)
		if g := s.want(stack, Read); g.ID != was || g.At != stack.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
		s.counted(stack, 1)
		s.counted(copied, 0) // it still has two chassis in common with the one that answers
	}},
	{"somebody has said that an unclear one is a device of its own, and then the other one changes", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		was := s.of(core).ID
		twin := s.gear("twin", "192.0.2.9")
		twin.copies, twin.made = core, core.made // bought together, and set up from one image
		s.Hours(12)
		s.counted(twin, 0)
		s.press(twin, "", true)
		s.Hours(5)
		its := s.want(twin, Read).ID
		if its == was {
			s.t.Fatal("somebody has said that these are two")
		}
		s.start(core)
		core.engine = "engine-core-2"
		s.Hours(24)
		core.on = false
		s.Hours(48)
		if g := s.want(twin, Read); g.ID != its { // also while the other one is silent
			s.t.Errorf("it was %s, and is %s", its, g.ID)
		}
		s.start(core)
		s.Hours(6)
		if g := s.want(core, Read); g.ID != was || g.At != core.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
		s.different(core, twin)
	}},
	{"a switch that another one hears only over EDP", func(s *Scene) {
		core := s.gear("core", "192.0.2.1")
		s.pressed().Hours(5)
		quiet := s.gear("quiet", "192.0.2.2") // later, so nobody has ticked it
		quiet.marked, quiet.strong = false, false
		pc := s.addHost("pc", at(home, "192.0.2.3"), false)
		s.Hours(5)
		s.wantGot(quiet, loginV3.ID, 0, 0) // nothing says yet that it's gear
		core.hears = []*box{quiet}
		s.Hours(6)
		s.want(quiet, Read)
		s.different(core, quiet)
		s.wantGot(pc, loginV3.ID, 0, 0)
	}},
	{"a host has an access point's address, and after a power cut another access point has it", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		host := s.addHost("host", b.at[0], false)
		s.Hours(5) // whoever of the two answers, the login only goes there with the engine that has proved itself
		a.at, b.at = b.at, a.at
		a.moved, b.moved = s.Now, s.Now
		s.start(a)
		s.start(b)
		s.Hours(8) // two still have that address. That both access points are known makes it no less of a contest
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, a.at[0])
	}},
	{"gear is out of service, other gear and a host get its address, and it's brought back", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		its, id := a.at[0], s.of(a).ID
		s.do(TakeOut{id}, true)
		a.on = false
		s.Hours(2)
		s.start(b)
		s.move(b, its)
		host := s.addHost("host", its, false)
		s.guarded(its, a, 5)
		s.do(BringBack{id}, true) // it isn't there yet
		s.guarded(its, a, 5)
		s.start(a) // and now three have the address
		s.guarded(its, a, 5)
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, its)
	}},
	{"gear is deleted, other gear and a host get its address, and it's added again", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		its := a.at[0]
		s.do(Forget{s.of(a).ID}, true)
		a.on = false
		s.Hours(2)
		s.start(b)
		s.move(b, its)
		host := s.addHost("host", its, false)
		s.guarded(its, a, 5)
		s.do(SetByHand{At: its, Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.guarded(its, a, 5)
		s.start(a)
		s.guarded(its, a, 5)
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, its)
	}},
	{"gear is deleted, two other access points get its address, and it's added again", func(s *Scene) {
		a, b, c := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21"), s.gear("ap-c", "192.0.2.22")
		s.pressed().Hours(5)
		its := a.at[0]
		s.do(Forget{s.of(a).ID}, true)
		a.on = false
		s.Hours(2)
		s.start(b)
		s.start(c)
		s.move(b, its)
		s.move(c, its)
		s.guarded(its, a, 5)
		s.do(SetByHand{At: its, Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.guarded(its, a, 5)
		s.alerted(AlertContest, its)
	}},
	{"gear is deleted and added again while it's off, and only then other gear and a host get its address", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		its := a.at[0]
		s.do(Forget{s.of(a).ID}, true)
		a.on = false
		s.Hours(5)
		s.do(SetByHand{At: its, Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.start(b) // both come before the next sweep
		s.move(b, its)
		host := s.addHost("host", its, false)
		s.guarded(its, a, 5)
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, its)
	}},
	{"gear whose addresses can't be read is out of service, others get its address, and it's brought back", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		a.hides = true
		s.pressed().Hours(5)
		its, id := a.at[0], s.of(a).ID
		s.do(TakeOut{id}, true)
		a.on = false
		s.Hours(2)
		s.start(b)
		s.move(b, its)
		host := s.addHost("host", its, false)
		s.guarded(its, a, 5)
		s.do(BringBack{id}, true)
		s.guarded(its, a, 5)
		s.start(a)
		s.guarded(its, a, 5)
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, its)
	}},
	{"after a power cut, other gear answers once at an address, with its interfaces only, and then a host comes", func(s *Scene) {
		a, b := s.gear("ap-a", "192.0.2.20"), s.gear("ap-b", "192.0.2.21")
		s.pressed().Hours(5)
		its, was := a.at[0], s.of(a)
		a.on = false
		s.start(b)
		s.move(b, its)
		b.portsOnly = true
		for n := s.got(b, loginV3.ID); s.got(b, loginV3.ID) == n && s.hour < 40; { // until it has answered once
			s.Hour()
		}
		b.mute = true
		host := s.addHost("host", its, false)
		s.guarded(its, a, 10)
		s.wantGot(host, loginV3.ID, 0, 0)
		s.alerted(AlertContest, its)
		if g := s.of(a); g.ID != was.ID || slices.ContainsFunc(g.History, func(n int) bool { return s.answers[n] == b }) {
			s.t.Error("what the other one has answered counts as this one's")
		}
	}},
	{"a spare comes back", func(s *Scene) {
		spare := s.gear("spare", "192.0.2.1")
		s.pressed().Hours(3)
		was := s.of(spare)
		spare.on = false
		s.Hours(9 * 24)
		s.want(spare, Retired)
		s.start(spare)
		s.Hours(30)
		if g := s.want(spare, Read); g.ID != was.ID || g.Name != was.Name {
			s.t.Errorf("it was %s (%s), and is %s (%s)", was.ID, was.Name, g.ID, g.Name)
		}
	}},
}

// Play tells a story to a system, and reports each rule that was broken on the way.
func (x Story) Play(t testing.TB, sys System) {
	t.Helper()
	s := newScene(t, sys)
	defer func() {
		for _, b := range s.Broken[:min(5, len(s.Broken))] {
			t.Errorf("%s: %s", b.Rule, b.What)
		}
		if t.Failed() {
			t.Logf("this is what happened:\n%s", s.story(40))
		}
	}()
	x.is(s)
}

// RoutedSplitForReview needs the real server. The reference doesn't pin the engine behind
// a router, so it gets a signed reading of C even when the master moves away.
var RoutedSplitForReview = Story{"a stack splits behind a router, and the master moves with the larger part", splitBehindRouter(false)}

func splitBehindRouter(masterStays bool) func(*Scene) {
	return func(s *Scene) {
		stack := s.gear("stack", "203.0.113.1")
		stack.made.Serials = []string{"A", "B", "C"}
		s.pressed().Hours(3)
		was, ports := s.of(stack), stack.made.Ports
		small := s.gear("small", "203.0.113.1")
		if masterStays {
			// Only the engine identifies the old master behind a router. If it stays with C,
			// both parts can report which chassis they have.
			small.engine, small.started = stack.engine, stack.started
			stack.engine, stack.started = "engine-of-the-new-master", s.Now
		}
		small.made.Serials, small.made.Ports = []string{"C"}, ports[5:]
		stack.marked = false // so nobody hears of it before the message goes out
		stack.made.Serials, stack.made.Ports = []string{"A", "B"}, ports[:5]
		s.move(stack, at(home, "203.0.113.2"))
		s.Hours(12)
		if g := s.of(stack); g.ID != was.ID || len(g.History) > 0 && s.answers[g.History[len(g.History)-1]] == small {
			s.t.Error("a part has the history before the other one was looked for")
		}
		stack.marked = true
		s.Hours(60)
		if !masterStays {
			// A different engine at the old address is no proof that the stack has moved.
			g := s.of(stack)
			if g.ID != was.ID || g.At != was.At || !slices.Equal(g.History, was.History) || !slices.Contains(g.Questions, stack.at[0]) {
				s.t.Errorf("expected the original history at %v and a question about %v, got %v", was.At, stack.at[0], g)
			}
			s.counted(stack, 1)
			return
		}
		if g := s.want(stack, Read); g.ID != was.ID {
			s.t.Errorf("the larger part is %s, and the stack was %s", g.ID, was.ID)
		}
		s.different(stack, small)
	}
}

// printerComes has an access point break. Hours later, a printer that nobody has ever seen gets its address, has it alone for a day, and
// then the access point is back at another one.
func printerComes(s *Scene, later int) {
	ap := s.gear("ap", "192.0.2.20")
	ap.newID = true
	s.pressed().Hours(5)
	was := s.of(ap)
	ap.on = false
	s.Hours(later)
	printer := s.addHost("printer", at(home, "192.0.2.20"), false)
	s.Hours(24)
	s.start(ap)
	s.move(ap, at(home, "192.0.2.21"))
	s.Hours(8) // and nobody is asked
	g := s.want(ap, Read)
	if g.ID != was.ID || g.At != ap.at[0] {
		s.t.Errorf("it was %s, and is %s at %v", was.ID, g.ID, g.At)
	}
	if slices.ContainsFunc(g.History, func(n int) bool { return s.answers[n] == printer }) {
		s.t.Error("something of the printer counts as the access point's")
	}
}

// movesAndChanges has a stack move, and get a new master, a new MAC address and another chassis right after that. By the design it's asked again, because
// something has signed there and it's open who that is. The server only goes by what the new master shows itself, as a neighbor that names it: anybody could
// have got its place (coordinator, 2026-12-27).
func movesAndChanges(named bool) func(*Scene) {
	return func(s *Scene) {
		s.pressed()
		stack := s.gear("stack", "192.0.2.1")
		stack.made.Serials, stack.oneMAC = []string{"A", "B", "C", "D"}, true
		s.Hours(5)
		was := s.of(stack).ID
		stack.marked, stack.strong = false, false // only its MAC address says what it is
		s.move(stack, at(home, "192.0.2.9"))
		s.Hour()
		stack.made.Serials, stack.mac, stack.engine = []string{"B", "C", "D", "E"}, s.newMAC(), "engine-of-the-next-one"
		stack.marked, stack.strong = named, named
		s.start(stack)
		s.Hours(9 * 24)
		if g := s.want(stack, Read); g.ID != was || g.At != stack.at[0] {
			s.t.Errorf("it was %s, and is %s at %v", was, g.ID, g.At)
		}
		s.counted(stack, 1)
	}
}
