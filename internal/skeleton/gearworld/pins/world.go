package pins

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// box is a real thing in the network.
type box struct {
	name string
	on   bool
	at   netip.Addr
	// mac is who answers ARP, after late.
	mac    identity.MAC
	late   time.Duration
	lists  []Interface
	serial []string
	engine Engine
	boots  uint32
	// byAddress says that its engine is made from its address, and newEngine that it makes up another at each start.
	byAddress, newEngine bool
	// gear knows the login, with the passphrase that has this number. Something else only has an agent.
	gear   bool
	secret int
	marked bool
	// blank says that it doesn't say which hardware it is.
	blank bool

	since time.Time // when it last started or moved
	last  time.Time // its last reading
}

func (b *box) is() Engine {
	if b.byAddress {
		return addressEngine(b.at)
	}
	return b.engine
}

// memory is an entry in a kernel's neighbor table.
type memory struct {
	mac  identity.MAC
	when time.Time
}

// World is the network and what's known of it.
type World struct {
	sys    System
	r      *rand.Rand
	Now    time.Time
	boxes  []*box
	eyes   map[string]Eye
	secret int
	// remembers is what the kernel of each eye has from before.
	remembers map[string]map[netip.Addr]memory
	// whose is the device of each record: who has signed first at the address that it was given.
	whose   map[string]*box
	readers []*box // who has given each reading
	engines map[*box]map[Engine]bool
	macs    int

	// Astray are the logins that have reached something that they weren't for. Accepted are those that the decision puts up with, and
	// AsToday those of older eyes.
	Astray            []string
	Accepted, AsToday int
	// Strangers are the tries that have reached something with a mark that isn't gear of ours. That's a first contact, and allowed.
	Strangers int
	did       []string
	got       map[*box]int
	// byHand are the records that people have added, and unread is since when each hasn't been read.
	byHand  map[string]bool
	unread  map[string]time.Time
	service map[string]bool
	// Broken is what else is wrong.
	Broken []string
}

// NewWorld returns an empty one.
func NewWorld(sys System, seed uint64) *World {
	return &World{
		sys: sys, r: rand.New(rand.NewPCG(seed, 0x70696e73)), //nolint:gosec // the same each time
		Now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), eyes: map[string]Eye{}, remembers: map[string]map[netip.Addr]memory{},
		whose: map[string]*box{}, engines: map[*box]map[Engine]bool{}, got: map[*box]int{}, byHand: map[string]bool{}, unread: map[string]time.Time{}, service: map[string]bool{},
	}
}

func (w *World) notes(format string, args ...any) {
	w.did = append(w.did, w.Now.Format("02 15:04  ")+fmt.Sprintf(format, args...))
}

func (w *World) do(a Act) error {
	w.notes("%T %+v", a, a)
	err := w.sys.Do(w.Now, a)
	if err != nil {
		return err
	}
	switch a := a.(type) {
	case SetEye:
		w.eyes[a.ID] = a.Eye
	case SetByHand:
		delete(w.whose, a.ID)
		w.byHand[a.ID] = true
	case TakeOut:
		w.service[a.ID] = true
	case BringBack:
		delete(w.service, a.ID)
	case SetAddress:
		delete(w.whose, a.ID) // only a new address forgets who it was
	case Forget:
		delete(w.whose, a.ID)
	case Passphrase:
		w.secret++
	}
	return nil
}

func (w *World) mac() identity.MAC {
	w.macs++
	return identity.MustParseMAC(fmt.Sprintf("00:11:d8:01:%02x:%02x", w.macs/256, w.macs%256))
}

// add puts gear in the network. It answers with the MAC address of its management interface, which is no port's.
func (w *World) add(name, ip string) *box {
	b := &box{name: name, on: true, at: netip.MustParseAddr(ip), mac: w.mac(), serial: []string{"SN-" + name}, engine: madeUpEngine(name), boots: 1, gear: true, secret: w.secret, marked: true, since: w.Now}
	b.lists = []Interface{{MAC: b.mac}}
	for range 4 {
		b.lists = append(b.lists, Interface{MAC: w.mac(), Port: true})
	}
	w.boxes = append(w.boxes, b)
	return b
}

// stranger has an SNMP agent, and nothing that says that it's gear.
func (w *World) stranger(name, ip string) *box {
	b := w.add(name, ip)
	b.gear, b.marked, b.serial = false, false, nil
	return b
}

func (w *World) off(b *box) { b.on = false; w.notes("%s is off", b.name) }

func (w *World) start(b *box) {
	b.on, b.boots, b.since = true, b.boots+1, w.Now
	if b.newEngine {
		b.engine = madeUpEngine(fmt.Sprintf("%s-%d", b.name, b.boots))
	}
	w.notes("%s starts at %v with %s, boot %d", b.name, b.at, short(b.is()), b.boots)
}

func (w *World) moves(b *box, to netip.Addr) { b.at = to; w.start(b) }

func (w *World) there(ip netip.Addr) (all []*box) {
	for _, b := range w.boxes {
		if b.on && b.at == ip {
			all = append(all, b)
		}
	}
	return all
}

func (w *World) any(ip netip.Addr) *box {
	if all := w.there(ip); len(all) > 0 {
		return all[w.r.IntN(len(all))]
	}
	return nil
}

// Minutes lets some go by.
func (w *World) Minutes(n int) {
	for range n {
		w.Now = w.Now.Add(time.Minute)
		w.sys.Step(w.Now, w)
		w.checks()
	}
}

// breaks notes what's wrong. An older eye is treated as today, and what it files under the wrong device is, too.
func (w *World) breaks(format string, args ...any) {
	for _, e := range w.eyes {
		if e.Old {
			w.AsToday++
			return
		}
	}
	w.Broken = append(w.Broken, fmt.Sprintf(format, args...))
	w.notes("BROKEN: %s", w.Broken[len(w.Broken)-1])
}

// checks is what holds in every minute, whatever happens.
func (w *World) checks() {
	for _, x := range w.sys.Records() {
		if w.whose[x.ID] == nil && !w.byHand[x.ID] && len(x.History) > 0 {
			w.whose[x.ID] = w.readers[x.History[0]]
		}
		its := w.whose[x.ID]
		if n := len(x.History); n > 0 && its != nil && w.readers[x.History[n-1]] != its && x.Read {
			w.breaks("%s has a reading of %s, and is %s", x.ID, w.readers[x.History[n-1]].name, its.name)
		}
		if x.Engine != "" && its != nil && !w.engines[its][x.Engine] {
			w.breaks("%s has %s for proven, which has never signed", x.ID, short(x.Engine))
		}
		if n := len(w.sys.Pins(x.ID)); n > 8 {
			w.breaks("%s has %d MAC addresses", x.ID, n)
		}
		switch since, ok := w.unread[x.ID]; {
		case x.Read || w.service[x.ID]:
			delete(w.unread, x.ID)
		case !ok:
			w.unread[x.ID] = w.Now
		case w.Now.Sub(since) >= 2*Every && x.Why == "":
			w.breaks("%s isn't read, and nobody is told why", x.ID)
			w.unread[x.ID] = w.Now.Add(24 * time.Hour)
		}
	}
}

// Sweep is part of Wire.
func (w *World) Sweep(eye string) (all []Seen) {
	for _, b := range w.boxes {
		if b.on && w.eyes[eye].Attached && b.at.Is4() {
			all = append(all, Seen{b.at, b.mac})
		}
	}
	return all
}

// Marks is part of Wire.
func (w *World) Marks(eye string) (all []Seen) {
	for _, b := range w.boxes {
		if b.on && b.marked {
			s := Seen{IP: b.at}
			if w.eyes[eye].Attached && b.at.Is4() {
				s.MAC = b.mac
			}
			all = append(all, s)
		}
	}
	return all
}

func (w *World) meets(eye string, b *box) {
	if w.remembers[eye] == nil {
		w.remembers[eye] = map[netip.Addr]memory{}
	}
	// An entry stays for a while, whoever has the address now.
	if m, ok := w.remembers[eye][b.at]; !ok || m.mac == b.mac || w.Now.Sub(m.when) > time.Hour {
		w.remembers[eye][b.at] = memory{b.mac, w.Now}
	}
}

// Discover is part of Wire.
func (w *World) Discover(eye string, ip netip.Addr) (Engine, uint32, bool) {
	b := w.any(ip)
	if b == nil || b.is() == "" {
		return "", 0, false
	}
	w.meets(eye, b)
	return b.is(), b.boots, true
}

// WhoHas is part of Wire.
func (w *World) WhoHas(eye string, ip netip.Addr, wait time.Duration) (macs []identity.MAC, ok bool) {
	if !w.eyes[eye].Attached || !ip.Is4() {
		return nil, false
	}
	for _, b := range w.there(ip) {
		if b.late <= wait {
			macs = append(macs, b.mac)
		}
	}
	return macs, true
}

// Remembers is part of Wire.
func (w *World) Remembers(eye string, ip netip.Addr) (identity.MAC, bool) {
	m, ok := w.remembers[eye][ip]
	return m.mac, ok
}

// astray says why a message mustn't get to a box, if it mustn't.
func (w *World) astray(m Message, to *box) (why string, accepted bool) {
	attached := w.eyes[m.Eye].Attached && m.At.Is4()
	its := w.whose[m.Record]
	switch {
	case m.Try && !w.marks(to):
		return "a try, and it has no mark of its own", false
	case (m.Try || its == nil) && w.seen(m.At) && len(w.there(m.At)) > 1: // whichever eye sees it, none may
		return "a first contact while several answer", false
	case m.Try && m.Engine == "":
		return "a try that names no engine", false
	case m.Try || its == nil || its == to:
		return "", false
	case m.Engine != "" && w.engines[its][m.Engine]:
		// The engine that has proved itself has answered, and the message went to somebody else. With an address in it, that proves nothing
		// where the MAC address can be asked for.
		return "it's for " + its.name, !m.Engine.FromAddress() || !attached
	}
	return "it's for " + its.name, false
}

// seen says whether any eye can see who has an address.
func (w *World) seen(ip netip.Addr) bool {
	for _, e := range w.eyes {
		if e.Attached && ip.Is4() {
			return true
		}
	}
	return false
}

// marks says whether something is marked as gear. Where no eye sees MAC addresses, a mark is all that's known of an address, and
// nobody can say which of two it's from.
func (w *World) marks(b *box) bool {
	return b.marked || w.known(b) || !w.seen(b.at) && slices.ContainsFunc(w.there(b.at), func(o *box) bool { return o.marked })
}

// known says whether a device's own word is that it's gear: it has signed already.
func (w *World) known(b *box) bool { return b.gear && len(w.engines[b]) > 0 }

// Send is part of Wire. This is where everything is decided.
func (w *World) Send(m Message) Reply {
	to := w.any(m.At)
	if to == nil {
		return Reply{Outcome: Silent}
	}
	w.meets(m.Eye, to)
	w.got[to]++
	if m.Try && !to.gear {
		w.Strangers++
	}
	if why, accepted := w.astray(m, to); why != "" {
		switch {
		case w.eyes[m.Eye].Old:
			w.AsToday++
		case accepted:
			w.Accepted++
		default:
			w.Astray = append(w.Astray, fmt.Sprintf("%s at %v has got a login for %s: %s", to.name, m.At, short(m.Engine), why))
			w.notes("ASTRAY: %s", w.Astray[len(w.Astray)-1])
		}
	}
	switch {
	case m.Engine != "" && m.Engine != to.is():
		return Reply{Outcome: Silent}
	case !to.gear || to.secret != w.secret:
		return Reply{Outcome: NotAccepted}
	case m.Boots != to.boots:
		return Reply{Outcome: OutOfWindow, Boots: to.boots}
	}
	w.readers = append(w.readers, to)
	to.last = w.Now
	if w.engines[to] == nil {
		w.engines[to] = map[Engine]bool{}
	}
	w.engines[to][to.is()] = true
	if !m.Try && w.whose[m.Record] == nil {
		w.whose[m.Record] = to
	}
	r := Reply{Outcome: Signed, Boots: to.boots, Number: len(w.readers) - 1, Serials: to.serial, Interfaces: slices.Clone(to.lists)}
	if to.blank {
		r.Serials = nil
	}
	return r
}
