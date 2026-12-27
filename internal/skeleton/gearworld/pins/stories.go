package pins

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Where is what an eye can see. The rules are the full ones where it's attached. Elsewhere, nothing goes astray either.
type Where string

// The places. An older eye is treated as today, and people are told.
const (
	Attached     Where = "attached"
	BehindRouter Where = "behind a router"
	IPv6         Where = "IPv6"
	OlderEye     Where = "an older eye"
)

// Places are all of them.
var Places = []Where{Attached, BehindRouter, IPv6, OlderEye}

// Scene is a world for a story.
type Scene struct {
	*World
	t     testing.TB
	where Where
}

// Story is a fixed order of events.
type Story struct {
	Name string
	is   func(*Scene)
}

// Play tells a story to a system.
func (x Story) Play(t testing.TB, where Where, seed uint64, sys System) *World {
	t.Helper()
	s := &Scene{NewWorld(sys, seed), t, where}
	s.says(SetEye{Eye{ID: "eye-1", Attached: where != BehindRouter, Old: where == OlderEye}})
	x.is(s)
	for _, b := range append(slices.Clone(s.Astray), s.Broken...) {
		t.Errorf("%s", b)
	}
	if where == OlderEye {
		for _, r := range sys.Records() {
			if !r.Old && r.Read {
				t.Errorf("nobody is told that %s has an older eye", r.ID)
			}
		}
	}
	if t.Failed() {
		t.Logf("this is what happened:\n%s", s.told(40))
	}
	return s.World
}

func (w *World) told(last int) (out string) {
	for _, x := range w.did[max(0, len(w.did)-last):] {
		out += x + "\n"
	}
	return out
}

func (s *Scene) says(a Act) {
	s.t.Helper()
	if err := s.do(a); err != nil {
		s.t.Errorf("%T: %v", a, err)
	}
}

// ip is one of the addresses of the network.
func (s *Scene) ip(n int) string {
	if s.where == IPv6 {
		return fmt.Sprintf("2001:db8::%x", n)
	}
	return fmt.Sprintf("192.0.2.%d", n)
}

func (s *Scene) addr(n int) netip.Addr { return netip.MustParseAddr(s.ip(n)) }

// device is gear that somebody has set by hand, and that has been read for a while.
func (s *Scene) device(name string, n int) *box {
	b := s.add(name, s.ip(n))
	s.says(SetByHand{name, "eye-1", b.at})
	return b
}

func (s *Scene) record(id string) Record {
	for _, r := range s.sys.Records() {
		if r.ID == id {
			return r
		}
	}
	return Record{Why: "there's no such device"}
}

// of is the record of a box, whoever has made it.
func (s *Scene) of(b *box) Record {
	for id, x := range s.whose {
		if r := s.record(id); x == b && len(r.History) > 0 {
			return r
		}
	}
	return Record{Why: "nobody has found it"}
}

func (s *Scene) full() bool { return s.where == Attached }

// reads wants a box to be read, by the record that it has always had.
func (s *Scene) reads(b *box, id string) {
	s.t.Helper()
	if !s.full() {
		return
	}
	r := s.record(id)
	if n := len(r.History); !r.Read || n == 0 || s.readers[r.History[n-1]] != b || r.At != b.at || s.Now.Sub(b.last) > Every {
		s.t.Errorf("%v: %s isn't read as %s at %v: %q at %v, last %v", s.Now.Format("15:04"), b.name, id, b.at, r.Why, r.At, b.last.Format("15:04"))
	}
}

// unread wants a device not to be read, and people to know why.
func (s *Scene) unread(id string) {
	s.t.Helper()
	if r := s.record(id); s.full() && (r.Read || r.Why == "") {
		s.t.Errorf("%v: %s: read is %v, and why is %q", s.Now.Format("15:04"), id, r.Read, r.Why)
	}
}

// nothing wants a box never to have got anything.
func (s *Scene) nothing(b *box) {
	s.t.Helper()
	if n := s.got[b]; n > 0 && s.where != OlderEye {
		s.t.Errorf("%s has got %d messages", b.name, n)
	}
}

func (s *Scene) network() { s.says(SetNetwork{"eye-1"}) }

// back is the longest that a device may take to be read after a stranger has left: a refusal is tried again after 1 to 30 minutes.
const back = 31

// taken is a device whose address a stranger has. Something happens then, and the device comes back with a new engine.
func taken(name string, happens func(s *Scene, a *box)) Story {
	return Story{"a stranger has the address, and " + name, func(s *Scene) {
		a := s.device("ap", 1)
		a.newEngine = true
		s.Minutes(20)
		s.off(a)
		laptop := s.stranger("laptop", s.ip(1))
		s.Minutes(20)
		happens(s, a)
		s.Minutes(180)
		s.nothing(laptop)
		s.unread("ap")
		s.off(laptop)
		s.start(a)
		s.Minutes(back)
		s.reads(a, "ap")
	}}
}

// Stories has what the decision asks for as proof, in its order.
var Stories = []Story{
	// 1. Find R, and the ways in the review of its mend.
	{"another access point and a host have the address of one that's out of service and brought back", func(s *Scene) {
		a, b := s.device("ap", 1), s.device("other", 2)
		s.Minutes(20)
		s.off(a)
		host := s.stranger("host", s.ip(1))
		s.moves(b, s.addr(1))
		s.Minutes(20)
		s.says(TakeOut{"ap"})
		s.Minutes(60)
		s.says(BringBack{"ap"})
		s.Minutes(180)
		s.nothing(host)
		s.unread("ap")
		s.off(host)
		s.moves(b, s.addr(2))
		s.start(a)
		s.Minutes(back)
		s.reads(a, "ap")
		s.reads(b, "other")
	}},
	{"another access point and a host have the address of one that's deleted and added again", func(s *Scene) {
		a, b := s.device("ap", 1), s.device("other", 2)
		s.Minutes(20)
		s.off(a)
		host := s.stranger("host", s.ip(1))
		s.moves(b, s.addr(1))
		s.Minutes(20)
		s.says(Forget{"ap"})
		s.Minutes(20)
		s.says(SetByHand{"ap", "eye-1", s.addr(1)})
		s.Minutes(120)
		if s.full() {
			s.nothing(host)
		}
		s.unread("ap")
	}},
	{"two others have the address of one whose tables can't be read", func(s *Scene) {
		a, b := s.device("ap", 1), s.device("other", 2)
		a.lists = nil
		s.Minutes(20)
		s.off(a)
		host := s.stranger("host", s.ip(1))
		s.moves(b, s.addr(1))
		s.Minutes(120)
		s.nothing(host)
		s.unread("ap")
		s.off(host)
		s.moves(b, s.addr(2))
		s.start(a) // the engine is the same, and that's enough
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"another access point answers with its interfaces only, and then both have the address", func(s *Scene) {
		a, b := s.device("ap", 1), s.device("other", 2)
		s.Minutes(20)
		s.off(a)
		b.blank = true
		s.moves(b, s.addr(1))
		s.Minutes(20)
		a.newEngine = true
		s.start(a)
		s.Minutes(120)
		s.moves(b, s.addr(2))
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"a host has an access point's address, and after a power cut another one has it", func(s *Scene) {
		a, b := s.device("ap", 1), s.device("other", 2)
		s.Minutes(20)
		host := s.stranger("host", s.ip(1))
		s.Minutes(60)
		s.off(a)
		s.off(b)
		s.Minutes(3)
		b.newEngine = true
		s.moves(b, s.addr(1))
		s.Minutes(180)
		if s.full() && s.got[host] > 0 {
			s.t.Logf("the host has got %d messages, with the right engine", s.got[host])
		}
		s.unread("ap")
	}},
	// 2. A restart.
	{"an access point restarts with a new engine", func(s *Scene) { restarts(s, true, false) }},
	{"an access point restarts with a new engine, and its boot count is back at 1", func(s *Scene) { restarts(s, true, true) }},
	{"an access point restarts with the same engine, and its boot count is back at 1", func(s *Scene) { restarts(s, false, true) }},
	// 3. Four that swap.
	{"four swap addresses after a power cut, next to a laptop with an agent", func(s *Scene) {
		s.network()
		var all []*box
		for i := range 4 {
			all = append(all, s.add(fmt.Sprintf("ap-%d", i+1), s.ip(i+1)))
			all[i].newEngine = i%2 == 0
		}
		s.Minutes(30)
		var ids []string
		for _, b := range all {
			ids = append(ids, s.of(b).ID)
			s.off(b)
		}
		s.Minutes(5)
		laptop := s.stranger("laptop", s.ip(1))
		for i, b := range all {
			s.moves(b, s.addr(i+2))
		}
		s.Minutes(120)
		s.nothing(laptop)
		for i, b := range all {
			s.reads(b, ids[i])
		}
	}},
	// 4. A stack.
	{"a stack gets a master that nobody has seen, by hand", func(s *Scene) {
		b := s.device("stack", 1)
		s.Minutes(20)
		s.nextMaster(b)
		b.lists = append(b.lists, Interface{MAC: b.mac})
		before := s.got[b]
		s.Minutes(180)
		s.unread("stack")
		if s.full() && s.got[b] != before {
			s.t.Errorf("the next master has got %d messages, and nobody has decided", s.got[b]-before)
		}
	}},
	{"a stack gets a master that nobody has seen, in a network", func(s *Scene) {
		s.network()
		b := s.add("stack", s.ip(1))
		b.serial = []string{"SN-1", "SN-2"}
		s.Minutes(20)
		id := s.of(b).ID
		s.nextMaster(b)
		b.lists = append(b.lists, Interface{MAC: b.mac})
		s.Minutes(back)
		s.reads(b, id)
	}},
	{"a stack gets a master that nobody has seen, in a network, and has no mark", func(s *Scene) {
		s.network()
		b := s.add("stack", s.ip(1))
		s.Minutes(20)
		id := s.of(b).ID
		b.marked = false
		s.nextMaster(b)
		s.Minutes(180)
		s.unread(id)
	}},
	{"a stack gets a master whose MAC address it lists itself", func(s *Scene) {
		b := s.device("stack", 1)
		next := s.mac()
		b.lists = append(b.lists, Interface{MAC: next})
		s.Minutes(20)
		b.mac, b.engine = next, madeUpEngine("next")
		s.Minutes(Every2)
		s.reads(b, "stack")
	}},
	// 5. Many at once.
	{"200 restart at once with new engines", func(s *Scene) {
		var all []*box
		for i := range 200 {
			b := s.device(fmt.Sprintf("ap-%d", i+1), i+1)
			b.newEngine = true
			all = append(all, b)
		}
		s.Minutes(20)
		configs, cut := s.sys.Configs(), s.sys.Cut()
		for _, b := range all {
			s.off(b)
		}
		s.Minutes(2)
		for _, b := range all {
			s.start(b)
		}
		s.Minutes(Every2)
		for _, b := range all {
			s.reads(b, b.name)
		}
		s.t.Logf("%s: %d configs, %d readings cut off", s.where, s.sys.Configs()-configs, s.sys.Cut()-cut)
	}},
	// 7. Each way to lose the pin.
	taken("the passphrase is changed", func(s *Scene, a *box) {
		s.says(Passphrase{})
		a.secret = s.secret
	}),
	taken("it's taken out of service and brought back", func(s *Scene, _ *box) {
		s.says(TakeOut{"ap"})
		s.Minutes(30)
		s.says(BringBack{"ap"})
	}),
	taken("the server restarts", func(s *Scene, _ *box) { s.says(Restart{}) }),
	taken("another eye gets it", func(s *Scene, _ *box) {
		s.says(SetEye{Eye{ID: "eye-2", Attached: s.where != BehindRouter, Old: s.where == OlderEye}})
		s.says(HandOver{"ap", "eye-2"})
	}),
	{"the hardware is unclear, and a stranger comes", func(s *Scene) {
		a := s.device("ap", 1)
		s.Minutes(20)
		a.blank = true
		s.Minutes(6)
		s.off(a)
		laptop := s.stranger("laptop", s.ip(1))
		s.Minutes(120)
		s.nothing(laptop)
		s.off(laptop)
		s.start(a)
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"it restarts with a new engine, and only knows the passphrase from before", func(s *Scene) {
		a := s.device("ap", 1)
		a.newEngine = true
		s.Minutes(20)
		s.says(Passphrase{})
		s.start(a)
		s.Minutes(180)
		s.unread("ap")
		a.secret = s.secret
		s.Minutes(61)
		s.reads(a, "ap")
	}},
	{"a new address forgets the engine", func(s *Scene) {
		a := s.device("ap", 1)
		s.Minutes(20)
		s.off(a)
		b := s.add("successor", s.ip(9))
		s.says(SetAddress{"ap", b.at})
		b.serial = a.serial // the same, with another board
		s.Minutes(Every2)
		s.reads(b, "ap")
	}},
	// 8. Both must still be found.
	{"two swap, and have no mark", func(s *Scene) {
		s.network()
		a, b := s.add("one", s.ip(1)), s.add("two", s.ip(2))
		s.Minutes(20)
		one, two := s.of(a).ID, s.of(b).ID
		a.marked, b.marked = false, false
		a.at, b.at = b.at, a.at
		s.Minutes(60)
		s.reads(a, one)
		s.reads(b, two)
	}},
	{"a known one has the address of a dead one, which comes back later", func(s *Scene) {
		s.network()
		a, b := s.add("dead", s.ip(1)), s.add("known", s.ip(2))
		s.Minutes(20)
		one, two := s.of(a).ID, s.of(b).ID
		s.off(a)
		s.moves(b, s.addr(1))
		s.Minutes(60)
		s.reads(b, two)
		s.moves(a, s.addr(7))
		s.Minutes(60)
		s.reads(a, one)
		s.reads(b, two)
	}},
	{"a newcomer has the address of a dead one", func(s *Scene) {
		s.network()
		a := s.add("dead", s.ip(1))
		s.Minutes(20)
		s.off(a)
		b := s.add("newcomer", s.ip(1))
		s.Minutes(60)
		if s.full() {
			s.reads(b, s.of(b).ID)
		}
	}},
	{"a laptop has the address of one in a network", func(s *Scene) {
		s.network()
		a := s.add("ap", s.ip(1))
		s.Minutes(20)
		id := s.of(a).ID
		s.off(a)
		laptop := s.stranger("laptop", s.ip(1))
		s.Minutes(24 * 60)
		s.nothing(laptop)
		s.unread(id)
		s.off(laptop)
		s.start(a)
		s.Minutes(back)
		s.reads(a, id)
	}},
	{"a stranger with a mark has the address of one in a network", func(s *Scene) {
		s.network()
		a := s.add("ap", s.ip(1))
		s.Minutes(20)
		id := s.of(a).ID
		s.off(a)
		fake := s.stranger("fake", s.ip(1))
		fake.marked = true
		s.Minutes(180)
		s.unread(id)
		s.off(fake)
		s.start(a)
		s.Minutes(back)
		s.reads(a, id)
	}},
	// 9. Whose MAC address it is.
	{"a gateway's virtual MAC address moves to the other router", func(s *Scene) {
		a := s.device("router", 1)
		a.lists = append(a.lists, Interface{MAC: identity.MustParseMAC("00:00:5e:00:01:07"), Virtual: true})
		a.mac = a.lists[len(a.lists)-1].MAC
		s.Minutes(20)
		s.off(a)
		b := s.add("peer", s.ip(1))
		b.mac = a.mac
		s.Minutes(120)
		s.nothing(b)
		s.unread("router")
		s.off(b)
		s.start(a)
		s.Minutes(back)
		s.reads(a, "router")
	}},
	{"a router answers with twelve MAC addresses, one after the other", func(s *Scene) {
		a := s.device("router", 1)
		for range 12 {
			a.mac = s.mac()
			a.lists = append(a.lists, Interface{MAC: a.mac})
			s.Minutes(10)
		}
		a.newEngine = true
		s.start(a)
		s.Minutes(Every2)
		s.reads(a, "router")
	}},
	// 10. Who answers, and when.
	{"a stranger answers 600 ms later", func(s *Scene) {
		a := s.device("ap", 1)
		a.newEngine = true
		s.Minutes(20)
		laptop := s.stranger("laptop", s.ip(1))
		laptop.late = 600 * time.Millisecond
		laptop.engine = "" // it says nothing itself, and only a message could reach it
		s.off(a)
		s.Minutes(1)
		s.start(a)
		s.Minutes(120)
		s.nothing(laptop)
		s.off(laptop)
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"the kernel still remembers who was there before", func(s *Scene) {
		a := s.device("ap", 1)
		a.newEngine = true
		s.Minutes(21)
		s.off(a)
		laptop := s.stranger("laptop", s.ip(1)) // the kernel still has the device's MAC address
		s.Minutes(90)
		s.nothing(laptop) // and now it has the laptop's
		s.off(laptop)
		s.start(a)
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	// 11. What isn't one device's alone.
	{"two devices list one MAC address", func(s *Scene) {
		a, b := s.device("one", 1), s.device("two", 2)
		b.lists[0].MAC, b.mac = a.mac, a.mac
		s.Minutes(20)
		s.off(a)
		before := s.got[b]
		s.moves(b, s.addr(1))
		s.Minutes(120)
		if s.full() && s.got[b] != before {
			s.t.Errorf("%s has got %d messages for the other one", b.name, s.got[b]-before)
		}
		s.unread("one")
	}},
	{"two devices have one engine ID, and swap", func(s *Scene) {
		a, b := s.device("one", 1), s.device("two", 2)
		b.engine = a.engine
		s.Minutes(20)
		a.at, b.at = b.at, a.at
		s.Minutes(60)
	}},
	{"the engine ID is made from the address, and a stranger has that now", func(s *Scene) {
		a := s.device("ap", 1)
		a.byAddress = true
		s.Minutes(20)
		s.off(a)
		laptop := s.stranger("laptop", s.ip(1))
		laptop.byAddress = true
		s.Minutes(120)
		if s.full() {
			s.nothing(laptop)
		}
		s.unread("ap")
		s.off(laptop)
		s.start(a)
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"the engine ID is made from the address, and nobody knows a MAC address of its own", func(s *Scene) {
		a := s.device("ap", 1)
		a.byAddress, a.lists = true, nil
		s.Minutes(120)
		s.unread("ap")
	}},
	// 12. First contact.
	{"somebody adds a device while two answer", func(s *Scene) {
		laptop := s.stranger("laptop", s.ip(1))
		laptop.late = 600 * time.Millisecond
		a := s.device("ap", 1)
		s.Minutes(120)
		if s.full() {
			s.nothing(laptop)
			s.nothing(a)
		}
		s.unread("ap")
		s.off(laptop)
		s.Minutes(back)
		s.reads(a, "ap")
	}},
	{"a network finds something while two answer", func(s *Scene) {
		laptop := s.stranger("laptop", s.ip(1))
		a := s.add("ap", s.ip(1))
		s.network()
		s.Minutes(120)
		if s.full() {
			s.nothing(laptop)
			s.nothing(a)
		}
		s.off(laptop)
		s.Minutes(back)
		if s.full() {
			s.reads(a, s.of(a).ID)
		}
	}},
	{"an eye behind a router finds something, and an attached one sees two there", func(s *Scene) {
		laptop := s.stranger("laptop", s.ip(1))
		s.add("ap", s.ip(1))
		s.says(SetEye{Eye{ID: "eye-2", Old: s.where == OlderEye}})
		s.says(SetNetwork{"eye-2"})
		s.Minutes(120)
		if s.full() {
			s.nothing(laptop)
		}
	}},
	// 14 is in restarts. The accepted case: the right engine answers, and the message goes to the stranger next to it.
	{"a stranger has the address too, and the right engine answers", func(s *Scene) {
		s.device("ap", 1)
		s.Minutes(20)
		s.stranger("laptop", s.ip(1))
		s.Minutes(180)
	}},
}

// Every2 is when everything has had its turn once.
const Every2 = int(Every/time.Minute) + 1

func restarts(s *Scene, newEngine, one bool) {
	a := s.device("ap", 1)
	a.newEngine, a.boots = newEngine, 40
	s.Minutes(20)
	was, n := a.is(), len(s.record("ap").History)
	s.off(a)
	s.Minutes(2)
	if s.start(a); one {
		a.boots = 1
	}
	up := s.Now
	s.Minutes(Every2)
	s.reads(a, "ap")
	r := s.record("ap")
	if !newEngine && !r.Read {
		s.t.Errorf("%s: it has the same engine, and isn't read: %s", s.where, r.Why)
	}
	if !s.full() {
		return
	}
	if len(r.History) <= n {
		s.t.Errorf("it had %d readings, and has %d", n, len(r.History))
	}
	if newEngine && !slices.ContainsFunc(r.Before, func(f Former) bool { return f.Engine == was && !f.Until.Before(up) }) {
		s.t.Errorf("the engine from before isn't kept with its time: %v", r.Before)
	}
}

// nextMaster is another chassis of a stack, with an engine and a MAC address of its own.
func (s *Scene) nextMaster(b *box) {
	b.mac, b.engine, b.boots = s.mac(), madeUpEngine(b.name+"-next"), 1
	s.notes("%s has another master", b.name)
}
