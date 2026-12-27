package gearworld

// backsUp has the server make a backup. It returns false if it can't.
func (s *Scene) backsUp() bool {
	r, ok := s.sys.(Restorer)
	if ok {
		r.BackUp()
		s.backup = len(s.answers)
	}
	return ok
}

// restores puts the server back to the backup. What it has read since is gone, and it doesn't know any more whom it has told what. The network and the
// eyes are as they were a moment ago.
func (s *Scene) restores() {
	s.sys.(Restorer).Restore(s.Now) //nolint:forcetypeassert // see backsUp
	for n := s.backup; n < len(s.answeredAt); n++ {
		s.answeredAt[n].its = false
	}
	clear(s.lastAt2)
	clear(s.lastState)
	clear(s.replied)
}

// Restored are the stories about a server that knows an older network than there is.
var Restored = []Story{
	{"switches have moved since a backup, and it's restored", func(s *Scene) {
		a, b, moves, broken, stays := s.gear("a", "192.0.2.20"), s.gear("b", "192.0.2.21"), s.gear("moves", "192.0.2.22"), s.gear("broken", "192.0.2.23"), s.gear("stays", "192.0.2.24")
		s.pressed().Hours(24)
		ids := map[*box]string{}
		for _, x := range []*box{a, b, moves, broken, stays} {
			ids[x] = s.want(x, Read).ID
		}
		if !s.backsUp() {
			return
		}
		s.Hours(3)
		for _, x := range []*box{a, b, moves} {
			s.start(x)
		}
		s.move(a, at(home, "192.0.2.21"))
		s.move(b, at(home, "192.0.2.20"))
		s.move(moves, at(home, "192.0.2.30"))
		s.Hours(3)
		host := s.addHost("host", at(home, "192.0.2.22"), false)
		next := s.replaces(broken)
		s.Hours(36)
		check := func(when string) {
			s.t.Helper()
			for _, x := range []*box{a, b, moves, stays} {
				if g := s.want(x, Read); g.ID != ids[x] || g.At != x.at0() {
					s.t.Errorf("%s, %s was %s, and is %s at %v, not at %v", when, x.name, ids[x], g.ID, g.At, x.at0())
				}
			}
			if g := s.want(next, Read); g.ID == ids[broken] || g.At != next.at0() {
				s.t.Errorf("%s, the new one is %s at %v, and the broken one was %s", when, g.ID, g.At, ids[broken])
			}
			s.wantGot(host, loginV3.ID, 0, 0)
		}
		check("before the restore")
		s.restores()
		s.Hours(36)
		check("after the restore")
	}},
}

// HandedOver are the stories of a switch's address that a host gets while nobody can see that. Whoever is there after such a gap counts as the switch for a
// while, whatever MAC address that is. That's no reason to send them a login.
var HandedOver = []Story{
	{"a switch moves away, and a host gets its address while all eyes are off", handedOver(func(e *eye, _ *box, off bool) { e.alive = !off })},
	{"a switch moves away, and a host gets its address while the server is off", handedOver(func(e *eye, _ *box, off bool) { e.cut = off })},
	{"a switch is out of reach, and a host has its address once it's back at another one", handedOver(func(_ *eye, b *box, off bool) { b.on = !off })},
}

func handedOver(gap func(e *eye, b *box, off bool)) func(*Scene) {
	return func(s *Scene) {
		if _, ok := s.sys.(Restorer); !ok {
			return // the model has a login go to any engine at a device's address, as it was before it was tied to the device
		}
		moves, stays := s.gear("moves", "192.0.2.22"), s.gear("stays", "192.0.2.24")
		s.pressed().Hours(24)
		id := s.want(moves, Read).ID
		for _, e := range s.eyes {
			gap(e, moves, true)
		}
		s.Hours(5)
		s.start(moves)
		s.move(moves, at(home, "192.0.2.30"))
		host := s.addHost("host", at(home, "192.0.2.22"), false)
		for _, e := range s.eyes {
			gap(e, moves, false)
		}
		s.Hours(36)
		if g := s.want(moves, Read); g.ID != id || g.At != moves.at0() {
			s.t.Errorf("it was %s, and is %s at %v", id, g.ID, g.At)
		}
		s.want(stays, Read)
		s.wantGot(host, loginV3.ID, 0, 0)
	}
}
