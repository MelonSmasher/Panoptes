package pins

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// Days has a network in which something happens every few minutes: power cuts, swaps, strangers, new passphrases and restarts.
// Nothing may go astray meanwhile. In the end the strangers leave, everything is back at its place, and has to be read by the record
// that it had.
func Days(t testing.TB, where Where, seed uint64, days int, sys System) *World {
	t.Helper()
	s := &Scene{NewWorld(sys, seed), t, where}
	old := where == OlderEye
	s.says(SetEye{Eye{ID: "eye-1", Attached: where != BehindRouter, Old: old}})
	s.says(SetEye{Eye{ID: "eye-2", Attached: where != BehindRouter, Old: old}})
	s.network()
	var gear, strangers []*box
	for i := range 16 {
		name, n := fmt.Sprintf("gear-%d", i+1), i+1
		var b *box
		if i < 8 {
			b = s.device(name, n)
		} else {
			b = s.add(name, s.ip(n))
		}
		b.newEngine, b.byAddress = i%3 == 0, i%8 == 7
		b.lists = append(b.lists, Interface{MAC: s.mac()}, Interface{MAC: s.mac()}) // the next masters
		gear = append(gear, b)
	}
	s.Minutes(60)
	ids := map[*box]string{}
	for i, b := range gear {
		if ids[b] = s.of(b).ID; i < 8 {
			ids[b] = b.name
		}
	}
	pick := func(from []*box) *box { return from[s.r.IntN(len(from))] }
	out := map[string]bool{}
	for end := s.Now.Add(time.Duration(days) * 24 * time.Hour); s.Now.Before(end); s.Minutes(1 + s.r.IntN(40)) {
		switch b := pick(gear); s.r.IntN(12) {
		case 0, 1:
			s.start(b)
		case 2:
			s.off(b)
		case 3: // two that swap, among those that were set the same way
			o := gear[slices.Index(gear, b)/8*8+s.r.IntN(8)]
			b.at, o.at = o.at, b.at
			s.start(b)
			s.start(o)
		case 4, 5:
			x := s.stranger(fmt.Sprintf("stranger-%d", len(strangers)+1), s.ip(1+s.r.IntN(16)))
			x.marked, x.byAddress = s.r.IntN(4) == 0, s.r.IntN(4) == 0
			x.late = time.Duration(s.r.IntN(3)) * 300 * time.Millisecond
			strangers = append(strangers, x)
			s.notes("%s comes to %v, marked %v", x.name, x.at, x.marked)
		case 6:
			if len(strangers) > 0 {
				s.off(pick(strangers))
			}
		case 7:
			s.says(Passphrase{})
			for _, x := range gear {
				x.secret = s.secret
			}
		case 8:
			id := ids[b]
			if out[id] = !out[id]; out[id] {
				s.says(TakeOut{id})
			} else {
				s.says(BringBack{id})
			}
		case 9:
			s.says(Restart{})
		case 10:
			s.says(HandOver{ids[b], fmt.Sprintf("eye-%d", 1+s.r.IntN(2))})
		case 11:
			b.mac = b.lists[len(b.lists)-1-s.r.IntN(2)].MAC
			s.start(b)
		}
	}
	for _, x := range strangers {
		s.off(x)
	}
	for id, is := range out {
		if is {
			s.says(BringBack{id})
		}
	}
	for i, b := range gear {
		b.at = s.addr(i + 1)
		s.start(b)
	}
	s.Minutes(90)
	for _, b := range gear {
		s.reads(b, ids[b])
	}
	for _, x := range append(slices.Clone(s.Astray), s.Broken...)[:min(5, len(s.Astray)+len(s.Broken))] {
		t.Errorf("%s", x)
	}
	if t.Failed() {
		t.Logf("this is what happened:\n%s", s.told(60))
	}
	return s.World
}
