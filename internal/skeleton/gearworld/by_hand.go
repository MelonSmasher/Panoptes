package gearworld

import (
	"slices"
	"time"
)

// setByHand puts gear in the network and has an administrator set it for an eye.
func (s *Scene) setByHand(name, ip, eye string) *box {
	b := s.gear(name, ip)
	b.marked, b.strong = false, false
	s.sets(b, eye)
	return b
}

func (s *Scene) sets(b *box, eye string) {
	s.do(SetByHand{At: b.at[0], Port: 161, Eye: eye, Login: loginV3, Password: true}, true)
}

// ByHand are stories in which nothing is read because of a network. All gear is set by hand, so they're also for a server that can't find
// any by itself.
var ByHand = []Story{
	{"set by hand: a switch is taken away, and its name is free after a week", func(s *Scene) {
		core, other := s.setByHand("core", "192.0.2.1", "eye-1"), s.setByHand("other", "192.0.2.2", "eye-1")
		s.Hours(5)
		s.do(Rename{s.of(core).ID, "upstairs"}, true)
		was := s.want(core, Read)
		s.leave(core)
		s.Hours(6 * 24)
		s.want(core, Unreachable)
		s.Hours(3 * 24)
		if g := s.want(core, Retired); len(g.History) < len(was.History) {
			s.t.Error("its history is gone")
		}
		s.do(Rename{s.of(other).ID, was.Name}, true)
		s.want(other, Read)
	}},
	{"set by hand: a switch is taken away, and for three days nobody can look", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		s.leave(core)
		s.Hours(4 * 24)
		s.eyes[0].alive, s.eyes[1].alive = false, false
		s.Hours(3 * 24)
		s.eyes[0].alive, s.eyes[1].alive = true, true
		s.Hours(24) // that's day 8, and only on five anybody has looked
		s.want(core, Unreachable)
		s.Hours(4 * 24)
		s.want(core, Retired)
	}},
	{"set by hand: a switch lets in only another eye from now on, and somebody hands it over", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		was := s.want(core, Read)
		core.lets = "eye-2"
		s.Hours(4)
		s.want(core, Unreachable)
		s.do(HandOver{was.ID, "eye-2"}, true)
		n := s.late("eye-1", Task{Gear: was.ID, At: core.at[0], Port: 161, Login: loginV3.ID}, core)
		s.Hours(3)
		g := s.want(core, Read)
		if g.ID != was.ID || g.Eye != "eye-2" {
			s.t.Errorf("it was %s, and is %s, read by %s", was.ID, g.ID, g.Eye)
		}
		if slices.Contains(g.History, n) {
			s.t.Error("what the old eye said after that counts")
		}
		s.counted(core, 1)
	}},
	{"set by hand: a switch is only seen at another address, and nobody reads it there", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		s.move(core, at(home, "192.0.2.9"))
		s.Hours(12 * 24)
		s.want(core, Unreachable) // its MAC address is seen, so it's there
		s.leave(core)
		s.Hours(9 * 24)
		s.want(core, Retired)
	}},
	{"set by hand: a switch that was retired is set at another address", func(s *Scene) {
		spare := s.setByHand("spare", "192.0.2.1", "eye-1")
		s.Hours(5)
		was := s.want(spare, Read)
		spare.on = false
		s.Hours(9 * 24)
		s.want(spare, Retired)
		s.start(spare)
		s.move(spare, at(home, "192.0.2.9"))
		s.sets(spare, "eye-1")
		s.Hours(6)
		if g := s.want(spare, Read); len(g.History) <= len(was.History) || g.At != spare.at[0] {
			s.t.Errorf("it had %d readings, and has %d at %v", len(was.History), len(g.History), g.At)
		}
		s.counted(spare, 1)
	}},
	{"set by hand: a switch is off for six days, is back for an hour, and is off again", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		core.on = false
		s.Hours(6 * 24)
		s.start(core)
		s.Hours(2)
		s.want(core, Read)
		core.on = false
		s.Hours(6 * 24)
		s.want(core, Unreachable) // the days start again
		s.Hours(3 * 24)
		s.want(core, Retired)
	}},
	{"set by hand: a switch behind a router is gone, and a printer there turns down the login", func(s *Scene) {
		core := s.setByHand("core", "203.0.113.1", "eye-2")
		s.Hours(5)
		s.leave(core)
		printer := s.addHost("printer", core.at[0], false)
		s.Hours(10 * 24)
		if g := s.of(core); g.State == Read || g.State == Retired { // it may be gone, and only a person can say so
			s.t.Errorf("it's %q (%s)", g.State, g.Why)
		}
		s.leave(printer)
		s.Hours(9 * 24)
		s.want(core, Retired)
	}},
	{"set by hand: a switch is gone, and an eye sees that a printer has its address", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		s.leave(core)
		s.addHost("printer", core.at[0], false)
		s.Hours(10 * 24)
		s.want(core, Retired)
	}},
	{"set by hand: another switch has the address of one that's gone", func(s *Scene) {
		core := s.setByHand("core", "192.0.2.1", "eye-1")
		s.Hours(5)
		s.leave(core)
		next := s.gear("next", "192.0.2.1")
		next.marked, next.strong = false, false
		s.Hours(30)
		s.want(next, Read)
		s.different(core, next)
		s.Hours(int(8 * day / time.Hour))
		s.want(core, Retired)
	}},
}
