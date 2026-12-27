package gearworld

// twoSites is the scene with a second site, which has an address space, an eye and a network of its own.
func (s *Scene) twoSites() {
	s.addEye("eye-3", branch, attachedNet, "192.0.2.250")
	s.do(LetIn{"eye-3", branch}, true)
	s.do(NameNetwork{"b", branch, attachedNet, []Login{loginV3}, []string{"eye-3"}, true}, true)
}

// replaces puts another switch in place of a broken one. It gets the configuration of the old one, and with it the engine ID.
func (s *Scene) replaces(old *box) *box {
	s.leave(old)
	s.Hours(2)
	next := s.add("next", 8, []Place{old.at0()}, loginV3.ID)
	next.engine = old.engine
	s.start(next)
	return next
}

// apart checks that two are read, each where it is and as itself.
func (s *Scene) apart(a, b *box) {
	s.t.Helper()
	s.different(a, b)
	for _, x := range []*box{a, b} {
		if g := s.want(x, Read); g.At != x.at0() {
			s.t.Errorf("%s is at %v, and is said to be at %v", x.name, x.at0(), g.At)
		}
	}
}

// Replaced are the stories of a switch that breaks, gets a successor with the same configuration, and is back at another site once it's repaired.
var Replaced = []Story{
	{"a broken switch gets a successor with its configuration, and comes back at another site", func(s *Scene) {
		s.twoSites()
		old := s.gear("old", "192.0.2.1")
		s.pressed()
		s.do(PressNetwork{ID: "b"}, true)
		s.Hours(6)
		id := s.want(old, Read).ID
		next := s.replaces(old)
		s.Hours(5 * 24)
		if g := s.want(next, Read); g.ID == id {
			s.t.Errorf("the new one is %s, which is the old one", g.ID)
		}
		old.gone = false
		s.start(old)
		s.move(old, at(branch, "192.0.2.7"))
		s.Hours(36)
		s.apart(old, next)
	}},
	{"set by hand: a broken switch gets a successor with its configuration", func(s *Scene) {
		old := s.gear("old", "192.0.2.1")
		s.do(SetByHand{At: old.at0(), Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.Hours(6)
		id := s.want(old, Read).ID
		next := s.replaces(old)
		s.Hours(24)
		if g := s.want(next, Read); g.ID == id {
			s.t.Errorf("the new one is %s, which is the old one", g.ID)
		}
	}},
	{"set by hand: the other one of two that share an address answers there for three hours", func(s *Scene) {
		first := s.gear("old", "192.0.2.1")
		s.do(SetByHand{At: first.at0(), Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.Hours(6)
		id := s.want(first, Read).ID
		s.leave(first)
		other := s.add("next", 8, []Place{first.at0()}, loginV3.ID)
		other.engine = first.engine
		s.start(other)
		s.Hours(3)
		if g := s.want(other, Read); g.ID == id {
			s.t.Errorf("the other one is %s, which is the first one", g.ID)
		}
		s.leave(other)
		first.on, first.gone = true, false // it has been running all along
		s.Hours(3)
		if g := s.want(first, Read); g.ID != id {
			s.t.Errorf("the first one is back as %s, and was %s", g.ID, id)
		}
	}},
	{"set by hand: a broken switch gets a successor with its configuration, and is set at another site", func(s *Scene) {
		s.twoSites()
		old := s.gear("old", "192.0.2.1")
		s.do(SetByHand{At: old.at0(), Port: 161, Eye: "eye-1", Login: loginV3, Password: true}, true)
		s.Hours(6)
		s.want(old, Read)
		next := s.replaces(old)
		s.Hours(5 * 24)
		s.want(next, Read)
		old.gone = false
		s.start(old)
		s.move(old, at(branch, "192.0.2.7"))
		s.do(SetByHand{At: old.at0(), Port: 161, Eye: "eye-3", Login: loginV3, Password: true}, true)
		s.Hours(36)
		s.apart(old, next)
	}},
}
