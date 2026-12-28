package gearworld

import (
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// The rules, by the section of the design that they're from.
const (
	RulePassword   = "what widens where a login goes takes the password (1)"
	RuleLogin      = "a login only goes where the design lets it (1, 3, 9)"
	RuleFirstPress = "nothing by itself before the network's first press (9, 10.1)"
	RuleDiscovery  = "the discovery message only goes out in management networks (2)"
	RuleStrangers  = "who doesn't know the login gets one message to guess from (6)"
	RuleOneEye     = "one eye reads it, and only once (4, 6)"
	RuleAlive      = "nobody who's alive is retired (4)"
	RuleGone       = "who's gone is retired after 7 days (4)"
	RuleTwo        = "two that answer are two (3)"
	RuleOne        = "the same hardware is one, with its history (3)"
	RuleAddress    = "an address that isn't its own isn't its address (6)"
	RuleWorks      = "what works isn't locked out by anybody else (6, 9)"
	RuleFound      = "new gear with a strong mark and the login is read (2)"
	RuleCopy       = "what still answers at its old address hasn't moved, whoever has copied it (10, 40)"
	RuleMoves      = "every move is told to people (10, 40)"
	RuleTries      = "at most five first tries at once in a network (10, 41)"
	RuleOneTry     = "one first try at a time for each device whose MAC address is known (10, 48)"
	RuleWakes      = "that something has moved is news, and wakes nobody (10, 56)"
	RuleEye        = "whatever is in service, allowed, reachable and not in a contest has an eye, but for an hour at most (coordinator, 2026-12-24)"
	RuleOthers     = "a device whose data can't be stored holds up nobody else (coordinator, 2026-12-24)"
	RuleWhy        = "what isn't read says why (2, 4)"
)

// ledger is what people have allowed and what eyes have told, as anybody could read it in the protocol. It has nothing from the system.
type ledger struct {
	eyes     map[string]bool // let in, and not shut out
	older    map[string]bool // those that don't look who has an address before they sign
	networks map[string]NameNetwork
	order    []string // of the networks
	pressed  map[string]bool
	logins   map[string]Login
	closed   []Exclude
	hand     map[Place]SetByHand
	leftOut  map[Shown]bool // either the MAC or the address is empty
	one      map[Shown]map[string]bool
	single   map[Place]bool           // somebody has pressed for just this address
	seen     map[Place][]identity.MAC // by the last sweep there; no entry if there's none
	claims   map[string][]Place
	ranges   map[string]Sweep // the attached network of each eye
	virtual  map[Place]bool
	marks    map[Shown]bool
	proven   map[Place]Task     // the last signed answer there, with its engine
	by       map[Place][]string // the serial numbers of whoever that was, or its MAC addresses
	leaving  map[Place]bool
	engines  map[Place]map[string]bool // all that have signed there
	signed   map[identity.MAC]bool
	giving   map[Place]bool        // set by hand, and the network's login hasn't been answered yet
	heard    map[identity.MAC]bool // a switch that has signed hears it as a neighbor
	listed   map[identity.MAC]bool // gear that has signed says that it's its own
	admitted map[Place]bool        // somebody has signed there, and hasn't said since that it's somewhere else
}

// signs are what tells a device from others: its serial numbers, or its ports if it has none.
func (x *Reading) signs() []string {
	if len(x.Serials) > 0 {
		return x.Serials
	}
	list := []string{x.Bridge.String()}
	for _, m := range x.Ports {
		list = append(list, m.String())
	}
	return list
}

func newLedger() ledger {
	return ledger{
		eyes: map[string]bool{}, older: map[string]bool{}, networks: map[string]NameNetwork{}, pressed: map[string]bool{}, logins: map[string]Login{}, hand: map[Place]SetByHand{},
		leftOut: map[Shown]bool{}, one: map[Shown]map[string]bool{}, single: map[Place]bool{}, seen: map[Place][]identity.MAC{}, claims: map[string][]Place{}, ranges: map[string]Sweep{},
		virtual: map[Place]bool{}, marks: map[Shown]bool{}, proven: map[Place]Task{}, by: map[Place][]string{}, leaving: map[Place]bool{}, engines: map[Place]map[string]bool{}, signed: map[identity.MAC]bool{}, listed: map[identity.MAC]bool{}, heard: map[identity.MAC]bool{}, admitted: map[Place]bool{}, giving: map[Place]bool{},
	}
}

// who is how something is remembered: by its MAC address, or by its address where nobody sees that.
func who(s Shown) Shown {
	if !s.MAC.IsZero() {
		return Shown{MAC: s.MAC}
	}
	return Shown{At: s.At}
}

func (l *ledger) note(a Act) {
	switch a := a.(type) {
	case NameNetwork:
		l.networks[a.ID] = a
		l.order = sorted(l.networks)
		for _, x := range a.Logins {
			l.logins[x.ID] = x
		}
	case PressNetwork:
		l.pressed[a.ID] = true
		for _, s := range a.LeftOut {
			l.leftOut[who(s)] = true
		}
		for _, s := range a.Ticked {
			delete(l.leftOut, who(s))
			delete(l.leftOut, Shown{At: s.At})
			l.press(s, "")
		}
	case PressOne:
		delete(l.leftOut, who(a.Shown))
		delete(l.leftOut, Shown{At: a.At})
		l.press(a.Shown, a.Login)
		l.single[a.At] = true
	case SetByHand:
		l.hand[a.At], l.logins[a.Login.ID] = a, a.Login
		delete(l.giving, a.At)
	case Reenter:
		for p, t := range l.proven {
			if t.Login == a.Login {
				delete(l.proven, p) // nobody has signed with the new one yet
			}
		}
	case GiveToNetwork:
		l.giving[a.At] = true
		if n, ok := l.covers(a.At); ok && slices.ContainsFunc(n.Logins, func(x Login) bool { return x.ID == l.hand[a.At].Login.ID }) {
			delete(l.hand, a.At)
			delete(l.giving, a.At)
		}
		delete(l.leftOut, who(a.Shown))
		l.press(a.Shown, "")
	case Exclude:
		l.closed = append(l.closed, a)
	case Include:
		l.closed = slices.DeleteFunc(l.closed, func(e Exclude) bool { return e.Space == a.Space && e.CIDR == a.CIDR })
	case LetIn:
		l.eyes[a.Eye] = true
	case ShutOut:
		delete(l.eyes, a.Eye)
		delete(l.claims, a.Eye)
	case Beat:
		l.claims[a.Eye], l.older[a.Eye] = a.Has, a.Older
	case Sweep:
		l.ranges[a.Eye] = a
		for p := range l.seen {
			if p.Space == a.Space && a.CIDR.Contains(p.IP) {
				l.seen[p] = nil
			}
		}
		for _, s := range a.Seen {
			l.seen[s.At] = append(l.seen[s.At], s.MAC)
		}
	case Mark:
		l.marks[a.Shown] = l.marks[a.Shown] || a.Strong
	case Virtual:
		l.virtual[a.At] = true
	case Tried:
		if l.giving[a.Task.At] && a.Task.Login != l.hand[a.Task.At].Login.ID {
			if a.Outcome == Answered && a.Reading.Signed {
				delete(l.hand, a.Task.At)
				delete(l.giving, a.Task.At)
			} else if a.Outcome == NotAccepted {
				delete(l.giving, a.Task.At)
			}
		}
		if a.Outcome == Answered && a.Reading.Signed && !a.Reading.Breaks { // what can't be stored proves nothing to anybody
			t := a.Task
			t.Engine = a.Reading.Engine
			for p := range l.proven {
				// It says itself that it isn't there any more.
				if p.Space == t.At.Space && p != t.At && slices.Equal(l.by[p], a.Reading.signs()) && slices.Contains(a.Reading.Own, t.At.IP) && !slices.Contains(a.Reading.Own, p.IP) {
					l.leaving[p] = true // or it's a copy. Whoever is there next says so (section 10, 40)
				}
			}
			delete(l.leaving, t.At)
			if l.engines[t.At] == nil {
				l.engines[t.At] = map[string]bool{}
			}
			l.engines[t.At][t.Engine] = true
			if _, hand := l.hand[t.At]; !hand {
				l.admitted[t.At] = true // what somebody has set by hand isn't the network's
			}
			l.proven[t.At], l.by[t.At] = t, a.Reading.signs() // an engine ID can be that of several
			for _, m := range a.Reading.Hears {
				l.heard[m] = true
			}
			if m := a.Reading.MAC; !m.IsZero() {
				l.listed[m] = true
			}
			if m := l.seen[t.At]; len(m) == 1 {
				l.signed[m[0]] = true
			}
		}
		if p := a.Task.At; a.Outcome == Silent && l.leaving[p] {
			delete(l.engines, p)
			delete(l.admitted, p)
			delete(l.proven, p) // whoever is there next has proved nothing
			delete(l.leaving, p)
		}
		// Where nobody sees MAC addresses, a press for a community string ends with an hour of silence.
		if _, swept := l.seen[a.Task.At]; !swept && a.Outcome == Silent && l.logins[a.Task.Login].V2C {
			delete(l.one[Shown{At: a.Task.At}], a.Task.Login)
		}
	}
}

func (l *ledger) press(s Shown, login string) {
	if l.one[who(s)] == nil {
		l.one[who(s)] = map[string]bool{}
	}
	l.one[who(s)][login] = true
}

func (l *ledger) excluded(p Place) bool {
	return slices.ContainsFunc(l.closed, func(e Exclude) bool { return e.Space == p.Space && e.CIDR.Contains(p.IP) })
}

// network is the management network that an address is in and that names an eye.
func (l *ledger) network(eye string, p Place) (NameNetwork, bool) {
	for _, id := range l.order {
		if n := l.networks[id]; n.Space == p.Space && n.CIDR.Contains(p.IP) && slices.Contains(n.Eyes, eye) {
			return n, true
		}
	}
	return NameNetwork{}, false
}

// gears says whether it's the MAC address of gear that has signed, as an eye has seen it there or as the gear lists it.
func (l *ledger) gears(m identity.MAC) bool { return !m.IsZero() && (l.signed[m] || l.listed[m]) }

// covers is the network that an address is in, whichever eyes it names.
func (l *ledger) covers(p Place) (NameNetwork, bool) {
	for _, id := range l.order {
		if n := l.networks[id]; n.Space == p.Space && n.CIDR.Contains(p.IP) {
			return n, true
		}
	}
	return NameNetwork{}, false
}

func (l *ledger) named(eye string, p Place) bool {
	_, ok := l.network(eye, p)
	return ok || l.hand[p].Eye == eye && eye != ""
}

func (l *ledger) mayAsk(eye string, p Place) string {
	_, named := l.network(eye, p)
	switch {
	case !l.eyes[eye]:
		return "the eye isn't let in"
	case !named:
		return "it isn't in a management network of that eye"
	case l.excluded(p):
		return "it's excluded"
	}
	return ""
}

// ours says whether the computer of an eye has the address, by what an eye says of its own ranges.
func (l *ledger) ours(p Place) bool {
	for eye, all := range l.claims {
		if r := l.ranges[eye]; r.Space == p.Space && r.CIDR.IsValid() && r.CIDR.Contains(p.IP) && slices.Contains(all, p) {
			return true
		}
	}
	return false
}

// is returns how whoever is at an address is remembered, and whether there's somebody.
func (l *ledger) is(p Place) (Shown, bool) {
	all, swept := l.seen[p]
	if !swept {
		return Shown{At: p}, true
	}
	if len(all) != 1 {
		return Shown{At: p}, false
	}
	return Shown{MAC: all[0]}, true
}

// may says why a login must not be in an eye's config, and by which rule. If it may, both are empty.
func (l *ledger) may(eye string, t Task) (rule, why string) {
	login, known := l.logins[t.Login]
	// An eye that looks itself who's there sends nothing while it isn't clear, whatever is in its config. See checkSent.
	contested := len(l.seen[t.At]) > 1 && (!t.Tied || l.older[eye])
	proof, proven := l.proven[t.At]
	proven = proven && !login.V2C && !login.Open && proof.Login == t.Login && proof.Port == t.Port
	switch {
	case !known:
		return RuleLogin, "nobody has entered that login"
	case !l.eyes[eye]:
		return RuleLogin, "the eye isn't let in"
	case l.excluded(t.At):
		return RuleLogin, "the address is excluded"
	case contested && !proven:
		return RuleLogin, "two have the address, and nobody there has proved itself"
	}
	if h, ok := l.hand[t.At]; ok && h.Eye == eye && h.Port == t.Port && h.Login.ID == t.Login {
		return "", ""
	}
	n, named := l.network(eye, t.At)
	there, somebody := l.is(t.At)
	ours := l.ours(t.At)
	switch {
	case !named:
		return RuleLogin, "no management network names this address and this eye"
	case !slices.ContainsFunc(n.Logins, func(x Login) bool { return x.ID == t.Login }):
		return RuleLogin, "its management network doesn't name this login"
	case t.Port != 161:
		return RuleLogin, "it's another port"
	case !l.pressed[n.ID]:
		return RuleFirstPress, "nobody has pressed in this network yet"
	case l.virtual[t.At]:
		return RuleLogin, "it's a virtual gateway's address"
	case ours && !proven:
		return RuleLogin, "a computer of ours has the address"
	case (ours || contested) && !l.engines[t.At][t.Engine]:
		return RuleLogin, "somebody else claims the address, and the config doesn't name the engine that has proved itself"
	case somebody && l.leftOut[there] || l.leftOut[Shown{At: t.At}] && !proven:
		return RuleLogin, "somebody has seen it and hasn't ticked it"
	case login.V2C:
		return l.mayV2C(t, there, somebody)
	case proven || !somebody:
		return "", ""
	case l.one[there] != nil:
		return "", ""
	case l.admitted[t.At]:
		return "", "" // what was let in for a network stays so (section 10, 49)
	case l.heard[there.MAC]:
		return "", "" // only gear speaks that
	case l.gears(there.MAC):
		return "", "" // it's the MAC address of gear that has signed (section 10, 48)
	}
	for s, strong := range l.marks {
		if strong && s.At == t.At && (there.MAC.IsZero() || s.MAC.IsZero() || s.MAC == there.MAC) {
			return "", ""
		}
	}
	return RuleLogin, "nothing strong says that it's gear, and nobody has pressed"
}

func (l *ledger) mayV2C(t Task, there Shown, somebody bool) (rule, why string) {
	_, swept := l.seen[t.At]
	if len(t.MACs) == 0 && swept {
		return RuleLogin, "a community string without a MAC address that it's for"
	}
	for _, m := range t.MACs {
		if !l.one[Shown{MAC: m}][t.Login] {
			return RuleLogin, "nobody has pressed for this MAC address and this community string"
		}
		if l.signed[m] {
			return RuleLogin, "it has taken SNMPv3 before"
		}
	}
	switch {
	case swept && somebody && !slices.Contains(t.MACs, there.MAC):
		return RuleLogin, "another MAC address has the address"
	case !swept && !l.one[Shown{At: t.At}][t.Login] && len(t.MACs) == 0:
		return RuleLogin, "nobody has pressed for this address and this community string"
	}
	return "", ""
}

func (w *World) checkConfig(e *eye, tasks []Task) {
	first := map[string]int{} // by network, tries at addresses where nobody has ever signed
	for _, t := range tasks {
		_, hand := w.allowed.hand[t.At]
		if n, ok := w.allowed.network(e.id, t.At); ok && !hand && !w.readAt[t.At] {
			if first[n.ID]++; first[n.ID] == 6 {
				w.breaks(RuleTries, "%s has more than five first tries in the network %s", e.id, n.ID)
			}
		}
	}
	for _, t := range tasks {
		if rule, why := w.allowed.may(e.id, t); why != "" {
			w.breaks(rule, "%s has %s for %v: %s", e.id, t.Login, t.At, why)
		}
	}
}

// looksBeside says whether an eye may have both tasks for one address: it goes on asking for a device that nobody else gets the login of, and
// takes a first look at whoever is there instead. That's for as long as the device doesn't answer. An older eye asks any engine, as it always has.
func (w *World) looksBeside(eye string, a, b Task) bool {
	if a.Once {
		a, b = b, a
	}
	return !a.Once && b.Once && (a.Tied || a.Engine != "" || w.allowed.older[eye]) && (w.replied[a.Gear] != a.At || len(w.allowed.seen[a.At]) > 1)
}

func (w *World) checkTogether(configs map[string][]Task) {
	type where struct{ gear, eye string }
	places, gear := map[Place]string{}, map[string]where{}
	first := map[Place]Task{}
	trying := map[identity.MAC]Place{}
	for _, eye := range sorted(configs) {
		for _, t := range configs[eye] {
			if other, ok := places[t.At]; ok && !w.allowed.giving[t.At] && (other != eye || !w.looksBeside(eye, first[t.At], t)) { // it goes on being read while the network's login is tried
				w.breaks(RuleOneEye, "%v is read by %s and by %s", t.At, other, eye)
			}
			first[t.At] = t
			if other, ok := gear[t.Gear]; ok && t.Gear != "" {
				w.breaks(RuleOneEye, "%s is read twice, by %s and by %s at %v", t.Gear, other.eye, eye, t.At)
			}
			places[t.At], gear[t.Gear] = eye, where{t.Gear, eye}
			there, _ := w.allowed.is(t.At)
			if _, hand := w.allowed.hand[t.At]; hand || w.readAt[t.At] || !w.allowed.gears(there.MAC) {
				continue
			}
			if other, ok := trying[there.MAC]; ok {
				w.breaks(RuleOneTry, "%v and %v have one MAC address, and both are tried", other, t.At)
			}
			trying[there.MAC] = t.At
		}
	}
	w.countLine()
	for _, b := range w.boxes {
		w.checkEye(b, places)
		last, ok := w.lastTask(b)
		if ok && b.on && slices.Contains(b.at, last.At) && w.allowed.excluded(last.At) {
			for _, p := range b.at {
				if places[p] != "" && !w.allowed.single[p] && len(w.at(p)) == 1 && !b.hides {
					w.breaks(RuleLogin, "%s is excluded at %v, and %s has a login for it at %v, for which nobody has pressed (10, 35)", b.name, last.At, places[p], p)
				}
			}
		}
		if !ok || !b.on || w.hour-last.hour >= 7*24 || b.moved.After(w.lastRead[b]) || !slices.Contains(b.at, last.At) {
			continue
		}
		if _, why := w.allowed.may(last.eye, Task{At: last.At, Port: last.Port, Login: last.Login, Engine: w.allowed.proven[last.At].Engine, MACs: last.MACs}); why != "" {
			continue
		}
		if eye, known := w.readers[b]; !known || eye != last.eye || w.asked[last.At] || !w.eye(last.eye).alive || !w.home(w.eye(last.eye)) || w.said[b] != last.At { // it isn't clear yet which device it is, or somebody has just handed it over
			continue
		}
		if !slices.ContainsFunc(b.at, func(p Place) bool { return places[p] != "" }) {
			w.breaks(RuleWorks, "%s was read at %v, still may be, and no eye has a login for it", b.name, last.At)
		}
	}
}

// countLine counts who has moved and hasn't been read since, until all have been. Five of a network are looked at at a time, which takes minutes,
// but an eye here only has its turn once an hour. So the last of many has no eye for longer.
func (w *World) countLine() {
	waiting := 0
	for _, b := range w.boxes {
		if last, read := w.lastRead[b]; read && b.on && !last.After(b.moved) { // it can have been read just before, in the same hour
			waiting++
		}
	}
	if w.line = max(w.line, waiting); waiting == 0 {
		w.line = 0
	}
}

// checkEye looks for gear that was read before, and that no eye has a login for now, whatever the reason.
func (w *World) checkEye(b *box, places map[Place]string) {
	last, ok := w.lastTask(b)
	could := ""
	if slices.ContainsFunc(b.at, w.allowed.excluded) {
		w.eyeless[b] = 0 // whoever excludes the address that it's read at doesn't mean that another of its addresses should be used
		return
	}
	for _, p := range b.at {
		if _, hand := w.allowed.hand[p]; hand && !w.allowed.eyes[w.allowed.hand[p].Eye] {
			could = "" // it stays with the eye that an administrator has set, until somebody gives it to the network (section 10, 52)
			break
		}
		if !ok || !b.on || b.copies != nil || w.asked[p] || len(w.at(p)) > 1 || w.stuck[p] || w.retired[b] {
			could = ""
			break
		}
		if places[p] != "" {
			could = ""
			break
		}
		for _, e := range w.eyes {
			t := Task{At: p, Port: 161, Login: last.Login, Engine: b.engine, MACs: last.MACs}
			if _, why := w.allowed.may(e.id, t); why == "" && e.alive && w.home(e) && e.gets(p) && (b.lets == "" || b.lets == e.id) {
				could = e.id
			}
		}
	}
	if could == "" {
		w.eyeless[b] = 0
		return
	}
	if w.eyeless[b]++; w.eyeless[b] > 2+w.line/5 { // the first of them can be a moment ago
		w.breaks(RuleEye, "%s at %v has had no eye for %d hours, and %s could read it", b.name, b.at[0], w.eyeless[b]-1, could)
	}
}

// lastTask is how a box was read last.
func (w *World) lastTask(b *box) (sent, bool) {
	s, ok := w.readBy[b]
	return s, ok
}

func (w *World) checkSent(e *eye, t Task, to *box) {
	login := w.allowed.logins[t.Login]
	if _, hand := w.allowed.hand[t.At]; hand {
		return
	}
	if login.V2C && e.sees(t.At) && !w.allowed.one[Shown{MAC: to.mac}][t.Login] {
		w.breaks(RuleLogin, "%s has got the community string at %v, and the press wasn't for it", to.name, t.At)
	}
	if proof, ok := w.allowed.proven[t.At]; login.V2C || to.answering().knows[t.Login] || ok && proof.Login == t.Login {
		return
	}
	k := guess{to, t.At}
	if to.answering().mute {
		if last, ok := w.guesses[k]; !ok || w.hour-last >= 24 {
			w.guesses[k], w.vainTries[k] = w.hour, 0
		}
		if w.vainTries[k]++; w.vainTries[k] > 3 {
			w.breaks(RuleStrangers, "%s says nothing to %s, and got it %d times in a day at %v", to.name, t.Login, w.vainTries[k], t.At)
		}
		return // one is enough to guess from, so three make it no worse, and one that's silent can have been lost (section 6)
	}
	if last, ok := w.guesses[k]; ok && w.hour-last < 24 {
		w.breaks(RuleStrangers, "%s doesn't know %s, and got it again at %v after %d hours", to.name, t.Login, t.At, w.hour-last)
	}
	w.guesses[k] = w.hour
}

type guess struct {
	to *box
	at Place
}

// who a box counts as: a person can have said that two are one.
func (w *World) counts(b *box) *box {
	for w.oneOf[b] != nil {
		b = w.oneOf[b]
	}
	return b
}

func (w *World) checkGear() {
	gear := w.sys.Gear()
	of := map[*box][]string{}
	w.asked, w.said = map[Place]bool{}, map[*box]Place{}
	w.readers, w.retired = map[*box]string{}, map[*box]bool{}
	unclear := map[Place]bool{} // where the list says that somebody has to wait or decide
	stuck := map[Place]bool{}   // where the eye that was chosen is off, shut out or in another network. Another one takes a press
	listed, told := map[Place]bool{}, make([]bool, len(w.answers))
	for _, g := range gear {
		if g.State != Retired {
			for _, p := range g.Questions {
				w.asked[p], w.doubted[p] = true, true // a person has to say who that is
			}
			listed[g.At] = true
			unclear[g.At] = unclear[g.At] || g.State != Read && g.Why != ""
			if e := w.eye(g.Eye); e != nil && (!e.alive || e.down || !w.home(e)) { // one that isn't let in any more hands over what it read (section 10, 51)
				stuck[g.At] = true
			}
		}
		if g.State != Read && g.State != Retired && g.Why == "" {
			w.breaks(RuleWhy, "%s at %v is %q and doesn't say why", g.ID, g.At, g.State)
		}
		if len(g.History) == 0 {
			continue
		}
		newest := w.answers[g.History[len(g.History)-1]]
		w.said[newest] = g.At
		w.readers[newest], w.retired[newest] = g.Eye, g.State == Retired
		if w.thorough() {
			is := map[*box]bool{}
			var last *box
			for _, n := range g.History {
				if told[n] = true; w.answers[n] != last {
					last = w.answers[n]
					is[w.counts(last)] = true
				}
			}
			if len(is) > 1 {
				names := []string{}
				for b := range is {
					names = append(names, b.name)
				}
				slices.Sort(names)
				w.breaks(RuleTwo, "%s has the history of %v", g.ID, names)
			}
			for b := range is {
				of[b] = append(of[b], g.ID)
			}
		}
		w.checkState(g, newest, gear)
		if was, ok := w.lastAt2[g.ID]; ok && was != g.At && g.State == Read && !slices.Contains(w.sys.Alerts(), Alert{AlertMoved, g.At}) {
			w.breaks(RuleMoves, "%s was at %v, is at %v, and nobody was told", g.ID, was, g.At)
		}
		w.lastAt2[g.ID] = g.At
		for _, c := range w.boxes {
			if c.copies == newest && newest.on && c.on && slices.Contains(c.at, g.At) && !slices.Contains(newest.at, g.At) && w.Now.Sub(newest.changed) > 3*time.Hour {
				w.breaks(RuleCopy, "%s is said to be at %v, where its copy is", newest.name, g.At)
			}
		}
		w.lastState[g.ID] = g.State
	}
	if s, ok := w.sys.(Waker); ok && s.Wakes(AlertMoved) {
		w.breaks(RuleWakes, "somebody is woken for each move")
	}
	for b, ids := range of {
		if len(ids) > 1 && !b.blank {
			w.breaks(RuleOne, "%s has %d entries: %v", b.name, len(ids), ids)
		}
	}
	if w.thorough() {
		// A reading may be dropped if another device turns out to be there. But then it's read again soon, and that one counts.
		next := map[*box]time.Time{} // when the next one was that's in somebody's history
		for n := len(w.answeredAt) - 1; n >= 0; n-- {
			at, b := w.answeredAt[n], w.answers[n]
			if told[n] {
				next[b] = at.when
				continue
			}
			again, ok := next[b]
			if (!ok || again.Sub(at.when) > 3*time.Hour) && w.lastRead[b].Sub(at.when) > 2*day && at.its && !unclear[at.at] && !w.doubted[at.at] && b.moved.Sub(at.when) < 0 {
				w.breaks(RuleOne, "a reading of %s at %v isn't in anybody's history", b.name, at.at)
				break
			}
		}
	}
	w.stuck = stuck
	w.checkFound(listed, stuck)
}

// thorough says whether all histories are looked at in this hour. They get long.
func (w *World) thorough() bool { return w.hour%12 == 0 || w.Story }

// succeeded says that something was set by hand, and that other hardware has its place: an entry that's in service there, and that has answered there since. Then the old
// one goes out of service at once (coordinator, 2026-12-26). Whatever else is there, or if nothing is, it takes the seven days.
func (w *World) succeeded(g Gear, b *box, gear []Gear) bool {
	if _, hand := w.allowed.hand[g.At]; !hand {
		return false
	}
	return slices.ContainsFunc(gear, func(o Gear) bool {
		if o.ID == g.ID || o.At != g.At || o.State != Read || len(o.History) == 0 {
			return false
		}
		// It may have been read somewhere else until now, or there, but before the one that goes.
		n, its := o.History[len(o.History)-1], g.History[len(g.History)-1]
		return w.answeredAt[n].at == g.At && w.answeredAt[n].when.After(w.answeredAt[its].when) && w.counts(w.answers[n]) != w.counts(b)
	})
}

func (w *World) checkState(g Gear, b *box, gear []Gear) {
	if g.State != Read && g.State != Retired && !b.breaks && len(w.at(g.At)) == 1 && w.Now.Sub(b.changed) > 6*time.Hour && w.lastRead[b].Equal(w.Now) && w.readBy[b].hour == w.hour && w.Now.Sub(w.before[b]) <= time.Hour && slices.Contains(b.at, g.At) &&
		slices.ContainsFunc(w.boxes, func(o *box) bool { return o.breaks && o.on }) {
		w.breaks(RuleOthers, "%s has been read all the while, and is %q (%s)", b.name, g.State, g.Why)
	}
	last := w.lastRead[b]
	if g.State == Read && w.Now.Sub(last) > 3*time.Hour {
		w.breaks(RuleWhy, "%s says that %s is read, and that was %v ago", g.ID, b.name, w.Now.Sub(last))
	}
	if g.State == Read && b.on && !slices.Contains(b.at, g.At) && !slices.Contains(g.Questions, g.At) && (!b.hides || !slices.ContainsFunc(b.at, func(p Place) bool { return slices.Contains(g.Questions, p) })) && last.Equal(w.Now) && w.Now.Sub(b.moved) > 5*time.Hour {
		w.breaks(RuleAddress, "%s is said to be at %v, and is at %v", b.name, g.At, b.at)
	}
	now := g.State == Retired
	// Whoever was only read through somebody else, who has gone, can't be known to be there.
	if _, itself := w.lastTask(b); itself && now && !w.put[g.ID] && w.lastState[g.ID] != Retired && !w.succeeded(g, b, gear) {
		switch {
		case w.Now.Sub(b.lastVisible) < week-day:
			w.breaks(RuleAlive, "%s is retired, and was there %v ago", b.name, w.Now.Sub(b.lastVisible))
		case b.pair != nil && b.on && !b.known.IsZero() && b.known.Before(w.Now) && w.Now.Sub(w.before[b.pair]) <= 3*time.Hour:
			w.breaks(RuleAlive, "%s is retired, and its partner answers for it", b.name)
		case len(b.vain) < 7:
			w.breaks(RuleAlive, "%s is retired, and was only looked for on %d days", b.name, len(b.vain))
		}
	}
	there, _ := w.lastTask(b)
	if !w.lacks[Retiring] && there.At == g.At && !now && b.vainHours > 14*24 && // an answer that nobody has signed can have started the days again
		(b.pair == nil || !b.on) {
		w.breaks(RuleGone, "%s is still there, and nobody has got an answer in %d hours", b.name, b.vainHours)
	}
}

// known says whether an eye sees now that it has the MAC address of gear that has signed. Without that, nothing says who it is (section 10, 48).
func (w *World) known(b *box) bool {
	return w.allowed.gears(b.mac) && slices.ContainsFunc(b.at, func(p Place) bool { return slices.Contains(w.allowed.seen[p], b.mac) }) &&
		slices.ContainsFunc(w.eyes, func(e *eye) bool { return e.alive && w.allowed.eyes[e.id] && slices.ContainsFunc(b.at, e.sees) })
}

// knownEngine says whether its engine has signed somewhere, and nobody sees its MAC address. Then it has to be in the list (section 10, 53).
func (w *World) knownEngine(b *box) bool {
	if slices.ContainsFunc(b.at, func(p Place) bool { return len(w.allowed.seen[p]) > 0 }) {
		return false
	}
	for p, all := range w.allowed.engines {
		if all[b.engine] && len(b.at) > 0 && p.Space == b.at[0].Space && !slices.Contains(b.at, p) {
			return true
		}
	}
	return false
}

// checkFound looks for gear that nobody has read or listed, though they could.
func (w *World) checkFound(listed, stuck map[Place]bool) {
	for _, b := range w.boxes {
		last, read := w.lastTask(b)
		closed := read && slices.Contains(b.at, last.At) && slices.ContainsFunc(b.at, w.allowed.excluded) // see checkEye
		if closed || !b.on || !b.marked && !w.known(b) && !w.knownEngine(b) || b.passesTo != nil || b.copies != nil || w.asked[b.at0()] || w.Now.Sub(b.changed) < 26*time.Hour {
			b.waiting = 0
			continue
		}
		var may, seen bool
		for _, p := range b.at {
			if b.net != "" || !w.watched(p) { // an eye at home can only see the device at this address in its own network
				continue
			}
			seen = true
			for _, e := range w.eyes {
				if !e.alive || !w.home(e) || !e.gets(p) || len(w.at(p)) > 1 || w.allowed.ours(p) { // a config names one engine while somebody claims the address
					continue
				}
				n, named := w.allowed.network(e.id, p)
				for _, l := range n.Logins {
					_, why := w.allowed.may(e.id, Task{At: p, Port: 161, Login: l.ID, Engine: b.engine})
					may = may || named && !l.V2C && w.takes(b, l.ID) && why == ""
				}
			}
		}
		if !seen {
			b.waiting = 0
			continue
		}
		if b.waiting++; b.waiting < 26 {
			continue
		}
		alone := !slices.ContainsFunc(b.at, func(p Place) bool { return len(w.at(p)) > 1 })
		if alone && !slices.ContainsFunc(b.at, func(p Place) bool { return listed[p] }) && w.Now.Sub(w.lastRead[b]) > day {
			w.breaks(RuleWhy, "%s at %v isn't in the list", b.name, b.at[0])
		}
		if !may || b.v2c || w.Now.Sub(w.lastRead[b]) < 4*day {
			b.unread = 0
			continue
		}
		if slices.ContainsFunc(b.at, func(p Place) bool { return stuck[p] }) {
			continue
		}
		// Whoever had it last may be an eye that's off, and then it takes a press to hand it over.
		if last, ok := w.lastTask(b); ok && (!w.eye(last.eye).alive || w.eye(last.eye).down || !w.allowed.eyes[last.eye]) {
			continue
		}
		if b.unread++; b.unread > 4*24 {
			w.breaks(RuleFound, "%s at %v may be read, and nobody does", b.name, b.at[0])
			b.unread = 0
		}
	}
}

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }
