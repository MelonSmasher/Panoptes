package gearworld

import (
	"fmt"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// campus is a network as a real one was found to be: sixty switches in stacks, all of them with a single MAC address on all ports, two gateways
// that share a virtual address, and four of ten neighbors that don't say what they are.
type campus struct {
	*World
	stacks   []*box
	gateways [2]*box
	shared   Place
	n        int
	sunday   bool
}

// Campus lets a random campus run against a system for some days, and something happens about once in so many hours.
func Campus(sys System, seed uint64, days, every int) *World {
	w := &campus{World: NewWorld(sys, seed), shared: at(home, "192.0.2.1")}
	w.builds()
	for w.hour < days*24 && len(w.Broken) == 0 {
		switch {
		case w.hour == 3:
			w.do(NameNetwork{ID: "a", Space: home, CIDR: attachedNet, Logins: []Login{loginV3}, Eyes: []string{"eye-1", "eye-2"}, Password: true}, true)
		case w.hour == 8:
			w.presses()
		case w.hour > 72 && !w.sunday && w.Now.Weekday() == time.Sunday && w.Now.Hour() == 3:
			w.sunday = true
			w.notes("sunday", "everything is restarted")
			for _, b := range w.boxes {
				if b.on {
					w.start(b)
				}
			}
		case w.hour > 48 && w.r.IntN(every) == 0:
			w.happens()
		}
		w.Hour()
	}
	return w.World
}

func (w *campus) builds() {
	w.addEye("eye-1", home, attachedNet, "192.0.2.250")
	w.addEye("eye-2", home, secondNet, "198.51.100.250", attachedNet)
	for i := range w.gateways {
		w.gateways[i] = w.add(fmt.Sprintf("gateway-%d", i+1), 12, []Place{at(home, fmt.Sprintf("192.0.2.%d", 2+i))}, loginV3.ID)
		w.gateways[i].virtual = map[Place]identity.MAC{w.shared: identity.MustParseMAC("00:00:5e:00:01:01")}
	}
	w.takes1(0)
	if !w.lacks[Gateways] {
		w.virtual[w.shared] = true
	}
	for left := 60; left > 0; {
		n := min(left, 1+w.r.IntN(5))
		w.newStack(n)
		left -= n
	}
	for _, e := range w.eyes {
		w.do(LetIn{e.id, e.space}, true)
	}
}

// takes1 makes one of the gateways the active one.
func (w *campus) takes1(active int) {
	for i, b := range w.gateways {
		own := at(home, fmt.Sprintf("192.0.2.%d", 2+i))
		if b.at = []Place{own}; i == active {
			b.at = append(b.at, w.shared)
		}
	}
}

func (w *campus) newStack(chassis int) *box {
	w.n++
	b := w.add(fmt.Sprintf("stack-%d", w.n), 4, []Place{at(home, fmt.Sprintf("192.0.2.%d", 10+w.n))}, loginV3.ID)
	b.oneMAC, b.strong = true, w.n%5 > 1
	b.made.Serials = nil
	for i := range chassis {
		b.made.Serials = append(b.made.Serials, fmt.Sprintf("SN-%d-%d", w.n, i+1))
	}
	w.stacks = append(w.stacks, b)
	return b
}

// presses is the first press. Somebody knows all of them, and ticks those with a weak mark as well.
func (w *campus) presses() {
	p := PressNetwork{ID: "a"}
	for _, b := range w.boxes {
		s := Shown{At: b.at[0]}
		if m := w.allowed.seen[s.At]; len(m) == 1 {
			s.MAC = m[0]
		}
		p.Ticked = append(p.Ticked, s)
	}
	w.notes("press", "%d ticked", len(p.Ticked))
	w.do(p, true)
}

func (w *campus) any(is func(*box) bool) *box {
	all := slices.DeleteFunc(slices.Clone(w.stacks), func(b *box) bool { return b.gone || !is(b) })
	if len(all) == 0 {
		return nil
	}
	return all[w.r.IntN(len(all))]
}

func (w *campus) happens() {
	// Nobody can know a stack again that has got another MAC address, other chassis and another address while nobody has read it. So it only
	// changes again after somebody has.
	running := func(b *box) bool { return b.on && w.lastRead[b].After(b.changed.Add(2*time.Hour)) }
	several := func(b *box) bool { return running(b) && len(b.made.Serials) > 1 }
	switch k := w.r.IntN(100); {
	case k < 20:
		if b := w.any(several); b != nil {
			w.notes("master", "%s has a new one, and so another MAC address", b.name)
			b.mac = w.newMAC()
			w.start(b)
			b.engine = fmt.Sprintf("engine-%s-%d", b.name, b.boots)
		}
	case k < 30:
		if b := w.any(running); b != nil {
			w.notes("off", "%s", b.name)
			b.on = false
		}
	case k < 45:
		if b := w.any(func(b *box) bool { return !b.on }); b != nil {
			w.notes("on", "%s", b.name)
			w.start(b)
		}
	case k < 53:
		if b := w.any(several); b != nil && w.n < 200 {
			last := len(b.made.Serials) - 1
			out := w.newStack(1)
			out.made.Serials, b.made.Serials = []string{b.made.Serials[last]}, slices.Clone(b.made.Serials[:last])
			b.changed = w.Now
			w.notes("leaves", "a member of %s runs alone as %s", b.name, out.name)
		}
	case k < 61:
		if b := w.any(several); b != nil {
			w.n++
			b.made.Serials = append(slices.Clone(b.made.Serials[1:]), fmt.Sprintf("SN-new-%d", w.n))
			b.mac = w.newMAC()
			w.start(b)
			w.notes("repair", "a chassis of %s is replaced, its master", b.name)
		}
	case k < 69:
		if b := w.any(running); b != nil && w.n < 200 {
			w.n++
			w.move(b, at(home, fmt.Sprintf("192.0.2.%d", 10+w.n)))
			b.marked = false
			w.notes("moves", "%s, and only its MAC address says that it's gear", b.name)
		}
	case k < 79:
		active := 0
		if len(w.gateways[0].at) > 1 {
			active = 1
		}
		w.notes("failover", "%s is the active gateway", w.gateways[active].name)
		w.takes1(active)
	case k < 87:
		e := w.eyes[w.r.IntN(len(w.eyes))]
		e.alive = !e.alive
		w.notes("eye", "%s is there: %v", e.id, e.alive)
	case k < 93:
		if w.n < 200 {
			b := w.newStack(1 + w.r.IntN(4))
			w.notes("new", "%s, strong mark: %v", b.name, b.strong)
		}
	default:
		if b := w.any(running); b != nil {
			w.notes("gone", "%s, for good", b.name)
			w.leave(b)
		}
	}
}
