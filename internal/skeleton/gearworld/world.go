package gearworld

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

const (
	day  = 24 * time.Hour
	week = 7 * day
)

// box is a real thing in the network. Only the world knows which one is which.
type box struct {
	name   string
	on     bool
	gone   bool // for good
	at     []Place
	mac    identity.MAC // who answers ARP
	made   hardware.Facts
	knows  map[string]bool // logins that it takes
	secret map[string]int  // which passphrase of each it has
	v2c    bool            // it only has SNMPv2c
	// virtual are the MAC addresses that it has at some addresses instead of its own, as the active one of two gateways.
	virtual map[Place]identity.MAC
	// hears are its neighbors that speak nothing but EDP.
	hears []*box
	// oneMAC says that all of its ports have the MAC address that it's seen with, as with one maker. A stack has its master's.
	oneMAC bool
	// blank says that nothing in what it says tells it from others.
	blank bool
	// restless says that it's always just started, by its own word.
	restless bool
	// portsOnly says that nothing but its interfaces gets through.
	portsOnly bool
	// lists is what its address table has instead of its own addresses, as behind NAT.
	lists []netip.Addr
	// lacks says that its interfaces and its parts are read later than the rest.
	lacks bool
	// hides says that its address table is empty, as with a management port in a VRF of its own.
	hides   bool
	strong  bool
	marked  bool // something says that it's gear
	newID   bool // it makes up another engine at each start
	engine  string
	boots   uint32
	started time.Time
	// passesTo is the real switch that a host passes our questions on to.
	passesTo *box
	// forges says that somebody sends refusals in its name.
	forges bool
	// breaks says that something in what it says can't be stored.
	breaks bool
	// lets is the only eye that it answers, if it's set.
	lets string
	// copies is the running switch whose serial numbers, ports and login it has. mute answers the discovery message, and nothing after it.
	copies *box
	mute   bool
	// pair is the other one of a firewall pair. Only the active one has the address. turns counts how often they changed.
	pair *box
	// known says that both have been read at the address, and one of them again after the other.
	known time.Time
	here  bool // it was read at its own address, and not only through somebody else

	net string // the other network that it's in, see eye.net
	// proxy is where it answers ARP for everybody, and passes on what it gets for them.
	proxy       netip.Prefix
	changed     time.Time // when it last started, or got another address
	moved       time.Time // when it last got another address
	lastVisible time.Time // when an eye that may read it could last have known that it's there
	// vain are the days on which somebody could have looked for it where it was last, and it wasn't there, and vainHours the hours.
	vain            map[int]bool
	vainHours       int
	waiting, unread int // hours
}

// at0 is its first address, if it has one.
func (b *box) at0() Place {
	if len(b.at) == 0 {
		return Place{}
	}
	return b.at[0]
}

// goesBy is its MAC address as it says it itself. A copy says what the copied one does.
func (b *box) goesBy() identity.MAC {
	if b.copies != nil {
		return b.copies.goesBy()
	}
	return b.mac
}

// macAt is what answers ARP at one of its addresses.
func (b *box) macAt(p Place) identity.MAC {
	if m, ok := b.virtual[p]; ok {
		return m
	}
	return b.mac
}

func (b *box) real() bool { return b.made.Serials != nil }

// eye is an eye as it is, not as it's said to be.
type eye struct {
	id, space string
	attached  netip.Prefix
	reaches   []netip.Prefix
	alive     bool
	host      Place
	claims    []Place // addresses that it only claims to have
	down      bool    // its interface to all of these networks
	older     bool    // it doesn't know Task.Tied and Own
	// net is another network with the same addresses that its computer is in now. Empty: it's at home.
	net string
	// cut says that it can't reach the server. It goes on with the config and the passphrases that it has, and the server gets to know
	// later what came of that.
	cut     bool
	config  []Task
	secret  map[string]int
	waiting []outgoing
	where   *Where // what its last config with a login has said
}

// home says whether an eye is in our network, can say so to the server, and knows it by itself.
func (w *World) home(e *eye) bool {
	return e.net == "" && !e.cut && e.where.Is(w.gateways[""], w.there(e))
}

// around is what an eye sees where it is now.
func (w *World) around(e *eye) Around {
	a := Around{Network: e.attached}
	if m := w.gateways[e.net]; !m.IsZero() && !e.down {
		a.Gateway = Shown{Place{e.space, lastOf(e.attached)}, m}
	}
	for _, b := range w.boxes {
		for _, p := range b.at {
			if b.on && b.net == e.net && e.sees(p) {
				a.There = append(a.There, Shown{p, b.macAt(p)})
			}
		}
	}
	return a
}

// lastOf is the last address of a network that a computer can have.
func lastOf(n netip.Prefix) netip.Addr {
	b := n.Masked().Addr().As4()
	for i := n.Bits(); i < 31; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	return netip.AddrFrom4(b)
}

// there is who's in the eye's own network, by the MAC addresses that answer it.
func (w *World) there(e *eye) (all []identity.MAC) {
	for _, s := range w.around(e).There {
		all = append(all, s.MAC)
	}
	return all
}

// maySend says whether an eye sends a login where it is now.
func (w *World) maySend(e *eye, t Task) bool {
	if s, ok := w.sys.(Looks); ok {
		may := s.MaySend(e.id, w.Now, t, w.around(e))
		// A later check of the device itself can still stop a login. Check the network decision independently.
		if may && e.net != "" {
			w.breaks(RuleLogin, "%s cleared a task for %v in another network", e.id, t.At)
		}
		return may
	}
	return t.Where.Is(w.gateways[e.net], w.there(e))
}

func (e *eye) sees(p Place) bool { return !e.down && e.space == p.Space && e.attached.Contains(p.IP) }

func (e *eye) gets(p Place) bool {
	return !e.down && e.space == p.Space && (e.attached.Contains(p.IP) || slices.ContainsFunc(e.reaches, func(n netip.Prefix) bool { return n.Contains(p.IP) }))
}

// sent is a login that has left an eye for good.
type sent struct {
	hour int
	Task
	eye string
	to  *box
}

type given struct {
	at   Place
	when time.Time
	its  bool
}

// World is a network, those who work in it, and everything that they've allowed.
type World struct {
	sys   System
	r     *rand.Rand
	Now   time.Time
	hour  int
	boxes []*box
	eyes  []*eye
	// allowed is what people have allowed, which is what the rules go by.
	allowed ledger
	virtual map[Place]bool
	// gateways are the MAC addresses of the default gateways, by eye.net. Without any, eyes don't say one.
	gateways map[string]identity.MAC
	put      map[string]bool // what somebody has taken out of service or deleted
	secret   map[string]int  // the passphrase of each login that the server has
	// answers has who has given a reading, by its number.
	answers []*box
	log     []sent
	// lastRead is the hour of the last reading of a box.
	lastRead  map[*box]time.Time
	before    map[*box]time.Time // the reading before that
	readBy    map[*box]sent
	guesses   map[guess]int
	vainTries map[guess]int
	over      map[string]bool  // what an eye was to do once, and has
	replied   map[string]Place // where each device answered on its last attempt
	retired   map[*box]bool
	asked     map[Place]bool
	doubted   map[Place]bool  // where a person ever had to say who that is
	readAt    map[Place]bool  // where anybody was ever read
	eyeless   map[*box]int    // for how many hours nobody has had a login for it
	line      int             // how many had moved and waited for their first look at once
	stuck     map[Place]bool  // where the eye that was chosen is off or shut out
	said      map[*box]Place  // where each is, by what the system says
	readers   map[*box]string // the eye of each, by what the system says
	lastAt    map[Place]*box  // who has given the last reading there
	triedAt   map[Place]int   // the hour in which a login last went there
	// answeredAt says where and when a reading was given, and whether that address is its own.
	answeredAt []given
	// backup is how many readings there were at the backup.
	backup int
	// Story says that everything is checked in every hour.
	Story bool
	lacks map[Part]bool
	// oneOf are boxes that a person has declared to be one device with another.
	oneOf map[*box]*box

	lastState map[string]State
	lastAt2   map[string]Place
	macs      int
	Did       []string
	Counts    map[string]int
	// Broken are the rules that were broken, with what happened.
	Broken []Breach
}

// Breach is a rule that was broken.
type Breach struct{ Rule, What string }

// NewWorld returns a world with nothing in it.
func NewWorld(sys System, seed uint64) *World {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if s, ok := sys.(interface{ Starts() time.Time }); ok {
		now = s.Starts() // some have a database whose clock can't be set
	}
	lacks := map[Part]bool{}
	if s, ok := sys.(interface{ Lacks() []Part }); ok {
		for _, x := range s.Lacks() {
			lacks[x] = true
		}
	}
	return &World{
		lacks: lacks, sys: sys, r: rand.New(rand.NewPCG(seed, 0x67656172)), //nolint:gosec // the same each time
		Now: now, allowed: newLedger(), virtual: map[Place]bool{}, secret: map[string]int{}, put: map[string]bool{},
		lastRead: map[*box]time.Time{}, before: map[*box]time.Time{}, oneOf: map[*box]*box{}, lastState: map[string]State{}, lastAt2: map[string]Place{}, readBy: map[*box]sent{}, guesses: map[guess]int{}, vainTries: map[guess]int{}, readAt: map[Place]bool{}, doubted: map[Place]bool{}, over: map[string]bool{}, replied: map[string]Place{}, eyeless: map[*box]int{}, lastAt: map[Place]*box{}, triedAt: map[Place]int{}, Counts: map[string]int{},
	}
}

func (w *World) notes(kind, format string, args ...any) {
	w.Did = append(w.Did, fmt.Sprintf("day %2d %02d:00  %s: ", w.hour/24+1, w.hour%24, kind)+fmt.Sprintf(format, args...))
	w.Counts[kind]++
}

func (w *World) breaks(rule, format string, args ...any) {
	b := Breach{rule, fmt.Sprintf(format, args...)}
	w.Broken = append(w.Broken, b)
	w.notes("BROKEN", "%s: %s", rule, b.What)
}

// do tells the system, and notes what was allowed. want says whether it has to be accepted.
func (w *World) do(a Act, want bool) bool {
	err := w.sys.Do(w.Now, a)
	if (err == nil) != want {
		w.breaks(RulePassword, "%T %+v: accepted is %v, want %v (%v)", a, a, err == nil, want, err)
	}
	if want && err == nil {
		w.allowed.note(a)
		switch a := a.(type) {
		case Exclude:
			// A reply from before the exclusion says nothing about who
			// will be at that address when it is included again.
			maps.DeleteFunc(w.replied, func(_ string, p Place) bool {
				return p.Space == a.Space && a.CIDR.Contains(p.IP)
			})
		case TakeOut:
			w.put[a.Gear] = true
		case Forget:
			w.put[a.Gear] = true
			for p := range w.readAt {
				w.doubted[p] = true // its readings are gone with it
			}
		}
		if h, ok := a.(HandOver); ok {
			for _, g := range w.sys.Gear() {
				if set, hand := w.allowed.hand[g.At]; hand && g.ID == h.Gear {
					set.Eye = h.Eye // an administrator has said so
					w.allowed.hand[g.At] = set
				}
			}
			w.readers = map[*box]string{} // who reads what isn't known before the next look
		}
	}
	return err == nil
}

func (w *World) newMAC() identity.MAC {
	w.macs++
	return identity.MustParseMAC(fmt.Sprintf("00:11:d8:00:%02x:%02x", w.macs/256, w.macs%256))
}

// add puts a piece of gear in the network that takes some logins. ports is how many it has.
func (w *World) add(name string, ports int, at []Place, logins ...string) *box {
	b := &box{name: name, on: true, at: at, mac: w.newMAC(), knows: map[string]bool{}, secret: map[string]int{}, strong: true, marked: true, engine: "engine-" + name, boots: 1, started: w.Now, changed: w.Now, moved: w.Now, vain: map[int]bool{}}
	b.made.Serials = []string{"SN-" + name}
	for range ports {
		b.made.Ports = append(b.made.Ports, w.newMAC())
	}
	for _, l := range logins {
		b.knows[l], b.secret[l] = true, w.secret[l]
	}
	w.boxes = append(w.boxes, b)
	return b
}

// addHost puts something in the network that isn't gear, and takes no login. If it's marked, it acts like a switch.
func (w *World) addHost(name string, at Place, marked bool) *box {
	b := w.add(name, 0, []Place{at})
	b.made, b.marked, b.strong = hardware.Facts{}, marked, marked
	return b
}

func (w *World) start(b *box) {
	b.on, b.boots, b.changed = true, b.boots+1, w.Now
	b.started = w.Now.Add(55 * time.Minute) // it's asked right after that
	if b.newID {
		b.engine = fmt.Sprintf("engine-%s-%d", b.name, b.boots)
	}
}

func (w *World) move(b *box, at ...Place) { b.at, b.changed, b.moved = at, w.Now, w.Now }

func (w *World) leave(b *box) { b.on, b.gone = false, true }

// at returns everybody who answers at an address at home, and in where an eye is.
func (w *World) at(p Place) []*box { return w.in("", p) }

func (w *World) in(net string, p Place) (all []*box) {
	for _, b := range w.boxes {
		if b.on && b.net == net && slices.Contains(b.at, p) {
			all = append(all, b)
		}
	}
	return all
}

func (w *World) eye(id string) *eye {
	for _, e := range w.eyes {
		if e.id == id {
			return e
		}
	}
	return nil
}

// Hour lets an hour go by: eyes notice, ask and read, and then the rules are checked.
func (w *World) Hour() {
	w.hour++
	w.Now = w.Now.Add(time.Hour)
	for _, e := range w.eyes {
		if e.alive && w.allowed.eyes[e.id] {
			if !e.cut {
				w.delivers(e)
			}
			w.notice(e)
		}
	}
	w.sys.Tick(w.Now)
	configs := map[string][]Task{}
	for _, e := range w.eyes {
		configs[e.id] = w.sys.Config(e.id)
		w.checkConfig(e, configs[e.id])
	}
	w.checkTogether(configs)
	for _, e := range w.eyes {
		if e.alive && !e.down && w.allowed.eyes[e.id] { // an interface that's down is a gap, and nothing was tried
			if !e.cut {
				e.config, e.secret = configs[e.id], w.secretsNow()
				if s, ok := w.sys.(Looks); ok {
					s.Received(e.id)
				}
			}
			for _, t := range e.config {
				if t.Where != nil {
					e.where = t.Where
				}
				if w.maySend(e, t) {
					w.reads(e, t)
				}
			}
		}
	}
	for _, b := range w.boxes {
		if b.on && b.real() && slices.ContainsFunc(b.at, func(p Place) bool { return w.watched(p) && w.shows(b, p) }) {
			b.lastVisible, b.vain, b.vainHours = w.Now, map[int]bool{}, 0
		} else if last, ok := w.lastTask(b); ok && w.watched(last.At) && w.tells(last) {
			b.vain[w.hour/24], b.vainHours = true, b.vainHours+1
		}
	}
	w.checkGear()
}

// Hours lets some go by.
func (w *World) Hours(n int) {
	for range n {
		w.Hour()
	}
}

// outgoing is what an eye has noticed or read while it couldn't reach the server.
type outgoing struct {
	at  time.Time
	act Act
}

// says has the server know something that an eye has noticed, or keeps it until the eye can reach the server again.
func (w *World) says(e *eye, a Act) {
	if e.cut {
		e.waiting = append(e.waiting, outgoing{w.Now, a})
		return
	}
	w.do(a, true)
}

// delivers has an eye send all that it has kept, with the times from then.
func (w *World) delivers(e *eye) {
	now := w.Now
	for _, x := range e.waiting {
		w.Now = x.at
		w.do(x.act, true)
	}
	w.Now, e.waiting = now, nil
}

func (w *World) notice(e *eye) {
	if !e.cut {
		w.do(Beat{Eye: e.id, Has: append([]Place{e.host}, e.claims...), Down: e.down, Older: e.older, Gateway: w.gateways[e.net]}, true)
	}
	var seen []Shown
	for _, b := range w.boxes {
		if !b.on || b.net != e.net {
			continue
		}
		for _, p := range b.at {
			if e.sees(p) {
				seen = append(seen, Shown{p, b.macAt(p)})
			}
			if b.marked && e.gets(p) {
				m := Mark{Shown{At: p}, b.strong}
				if e.sees(p) {
					m.MAC = b.macAt(p)
				}
				w.says(e, m)
			}
		}
	}
	for _, b := range w.boxes {
		if !b.on || b.net != e.net || !b.proxy.IsValid() || !b.proxy.Overlaps(e.attached) {
			continue
		}
		for ip := b.proxy.Addr().Next(); b.proxy.Contains(ip.Next()); ip = ip.Next() { // not the network's own address, nor the broadcast
			if p := (Place{e.space, ip}); e.sees(p) && !slices.Contains(b.at, p) {
				seen = append(seen, Shown{p, b.mac})
			}
		}
	}
	if e.attached.IsValid() && !e.down {
		if gateway := w.gateways[e.net]; !gateway.IsZero() {
			seen = append(seen, Shown{Place{e.space, lastOf(e.attached)}, gateway})
		}
		w.says(e, Sweep{Eye: e.id, Space: e.space, CIDR: e.attached, Seen: seen})
	}
	for p := range w.virtual {
		if e.gets(p) {
			w.says(e, Virtual{p})
		}
	}
	if e.cut {
		return // whom to ask comes with a config
	}
	for _, p := range w.sys.Asks(e.id) {
		if why := w.allowed.mayAsk(e.id, p); why != "" {
			w.breaks(RuleDiscovery, "%s asks %v: %s", e.id, p, why)
		}
		if !e.gets(p) {
			continue
		}
		if all := w.in(e.net, p); len(all) > 0 {
			there := all[w.r.IntN(len(all))]
			b := there.answering()
			if b.on && b.engine != "" && (there != b || b.lets == "" || b.lets == e.id) {
				w.says(e, Hello{e.id, p, b.engine, b.boots, b.started})
			}
		}
	}
}

// takes says whether a box has the login with the passphrase that the server has.
func (w *World) takes(b *box, login string) bool {
	return b.knows[login] && b.secret[login] == w.secret[login]
}

// reenters changes the passphrase of a login on the server.
func (w *World) reenters(login string) {
	if !w.lacks[Confirmed] {
		w.do(Reenter{login, false}, false) // section 10, 59
	}
	if w.do(Reenter{login, true}, true) {
		w.secret[login]++
	}
}

// answering is who really answers when a box is asked.
func (b *box) answering() *box {
	if b.passesTo != nil && len(b.passesTo.at) > 0 {
		return b.passesTo
	}
	return b
}

// signsFor says whether an eye signs anything for the engine that answers at a task's address, where all these are. For tied logins, it does what
// itsOwn does in package snmp.
func (e *eye) signsFor(t Task, engine string, all []*box) bool {
	exact := t.Engine != "" && t.Engine == engine
	switch {
	case !t.Tied || e.older:
		return t.Engine == "" || exact
	case exact && !t.Once:
		return true // it has proved itself
	case t.Once && !exact:
		return false
	}
	strangers, macs := 0, map[identity.MAC]bool{}
	for _, b := range all {
		if m := b.macAt(t.At); !macs[m] {
			if macs[m] = true; !slices.Contains(t.Own, m) {
				strangers++
			}
		}
	}
	if t.Engine != "" && !t.Once {
		return e.sees(t.At) && strangers == 0 // another engine, as some make up whenever they start
	}
	// It has never signed. Behind a router, nobody can see who's there.
	if !e.sees(t.At) {
		return true
	}
	if len(t.Own) > 0 && !t.Once {
		return strangers == 0
	}
	return len(macs) <= 1
}

// reads is what a faithful eye does with a task. That it is faithful is for the tests of package snmp.
func (w *World) reads(e *eye, t Task) {
	if t.Once && w.over[t.Gear] {
		return
	}
	done := Tried{Eye: e.id, Task: t, Outcome: Silent}
	login := w.allowed.logins[t.Login]
	if all := w.in(e.net, t.At); len(all) > 0 && e.gets(t.At) {
		there := all[w.r.IntN(len(all))]
		b := there.answering()
		switch {
		case login.V2C && e.sees(t.At) && len(t.MACs) > 0 && (len(all) > 1 || !slices.Contains(t.MACs, there.mac)):
			done.Outcome = OtherMAC
		case !b.on || !login.V2C && b.engine == "" || there == b && b.lets != "" && b.lets != e.id:
		case !login.V2C && !e.signsFor(t, b.engine, all):
			done.Outcome = OtherEngine
		default:
			if asks := t.Tied && !e.older; asks && !login.V2C && len(all) > 1 && !w.allowed.engines[t.At][b.engine] {
				w.breaks(RuleLogin, "%s has got %s at %v, where %d are, and has never proved itself there", there.name, t.Login, t.At, len(all))
			}
			w.checkSent(e, t, there)
			w.triedAt[t.At] = w.hour
			takes := b.knows[t.Login] && b.secret[t.Login] == e.secret[t.Login] // an eye that's cut off can have an old one
			w.log = append(w.log, sent{w.hour, t, e.id, there})
			switch {
			case b.mute:
			case !takes && login.V2C: // who doesn't know a community string says nothing
			case !takes || b.forges && w.r.IntN(2) == 0:
				done.Outcome = NotAccepted
			default:
				done.Outcome, done.Reading = Answered, w.reading(b, !login.V2C)
				w.readAt[t.At] = true
				w.answeredAt = append(w.answeredAt, given{t.At, w.Now, slices.Contains(b.at, t.At) && !b.breaks && !e.cut})
				if b.pair != nil && w.lastAt[t.At] == b.pair && b.here {
					b.known, b.pair.known = orNow(b.known, w.Now), orNow(b.pair.known, w.Now)
				}
				w.lastAt[t.At] = b
				if there == b {
					b.here = true
					w.readBy[b] = sent{w.hour, t, e.id, b}
				}
			}
		}
	}
	w.over[t.Gear] = done.Outcome != Silent
	if done.Outcome == Answered {
		w.replied[t.Gear] = t.At
	} else {
		delete(w.replied, t.Gear)
	}
	w.says(e, done)
}

func (w *World) reading(b *box, signed bool) *Reading {
	r := &Reading{Number: len(w.answers), Signed: signed, Facts: b.made, Breaks: b.breaks, MAC: b.mac}
	if signed {
		r.Engine, r.Boots, r.Started = b.engine, b.boots, b.started
		if b.restless {
			r.Started = w.Now
		}
	}
	r.Bridge = b.goesBy()
	for _, o := range b.hears {
		if o.on {
			r.Hears = append(r.Hears, o.mac)
		}
	}
	if b.oneMAC || b.copies != nil && b.copies.oneMAC {
		r.Ports = slices.Repeat([]identity.MAC{b.goesBy()}, len(b.made.Ports))
	}
	if signed && len(r.Serials) > 1 && w.Now.Sub(b.started) < 10*time.Minute {
		r.Serials = r.Serials[:1] // the other chassis aren't up yet
	}
	if b.blank {
		r.Facts, r.Bridge = hardware.Facts{Serials: []string{}}, identity.MAC{}
		r.MAC = identity.MAC{} // with that one, it could be told from others
	}
	if b.portsOnly {
		r.Serials, r.Bridge = nil, identity.MAC{}
	}
	if b.lacks {
		r.Facts, r.Bridge = hardware.Facts{}, identity.MAC{}
	}
	if b.lists != nil {
		r.Own = b.lists
	} else if !b.hides && !b.portsOnly {
		for _, p := range b.at {
			r.Own = append(r.Own, p.IP)
		}
	}
	w.answers = append(w.answers, b)
	w.before[b], w.lastRead[b] = w.lastRead[b], w.Now
	return r
}

// late is a reading that an eye had begun before somebody else got its task.
func (w *World) late(eye string, t Task, b *box) int {
	r := w.reading(b, true)
	w.answeredAt = append(w.answeredAt, given{t.At, w.Now, false})
	w.do(Tried{Eye: eye, Task: t, Outcome: Answered, Reading: r}, true)
	return r.Number
}

// watched says whether an eye that's there may read at an address, and can.
func (w *World) watched(p Place) bool {
	return !w.allowed.excluded(p) && slices.ContainsFunc(w.eyes, func(e *eye) bool {
		return e.alive && w.home(e) && w.allowed.eyes[e.id] && e.gets(p) && w.allowed.named(e.id, p)
	})
}

// shows says whether anybody could know that it's there: an eye sees its MAC address, or it's where it was read last.
func (w *World) shows(b *box, p Place) bool {
	last, ok := w.lastTask(b)
	return ok && last.At == p && w.lastAt[p] == b || slices.ContainsFunc(w.eyes, func(e *eye) bool { return e.alive && w.home(e) && w.allowed.eyes[e.id] && e.sees(p) })
}

// tells says whether anybody can know who's at an address: nobody, or somebody who has signed or got a login lately. That
// somebody else has a MAC address there says little: a stack gets another one with its next master. Only over SNMPv2c, the
// MAC address is all that a device is known by.
func (w *World) tells(last sent) bool {
	p := last.At
	all := w.at(p)
	if len(all) == 1 && w.allowed.logins[last.Login].V2C && slices.ContainsFunc(w.eyes, func(e *eye) bool { return e.alive && w.home(e) && w.allowed.eyes[e.id] && e.sees(p) }) {
		return true
	}
	tried, ok := w.triedAt[p]
	if len(all) == 1 && all[0].breaks {
		return false // what it says gets nowhere
	}
	return len(all) == 0 || slices.ContainsFunc(all, func(b *box) bool { return w.Now.Sub(w.lastRead[b]) <= 2*time.Hour }) || ok && w.hour-tried < 24 && w.seen(p) // where nobody sees MAC addresses, a refusal doesn't say who that is
}

// seen says whether an eye sees who has an address.
func (w *World) seen(p Place) bool {
	return slices.ContainsFunc(w.eyes, func(e *eye) bool { return e.alive && w.home(e) && w.allowed.eyes[e.id] && e.sees(p) })
}

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }

// orNow is when something was known first.
func orNow(known, now time.Time) time.Time {
	if known.IsZero() {
		return now
	}
	return known
}

// story is the end of what has happened.
func (w *World) story(last int) string {
	return strings.Join(w.Did[max(0, len(w.Did)-last):], "\n")
}

// secretsNow are the passphrases that the server has, for a box that gets them all.
func (w *World) secretsNow() map[string]int { return maps.Clone(w.secret) }
