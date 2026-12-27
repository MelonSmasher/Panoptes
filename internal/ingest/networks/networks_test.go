package networks

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

var start = time.Date(2026, 3, 2, 8, 0, 0, 0, time.UTC) // a Monday

func at(ip, mac byte, kind Kind) Answer {
	return Answer{Neighbor: Neighbor{netip.AddrFrom4([4]byte{192, 0, 2, ip}), identity.MAC{0, 0x11, 0x22, 0, 0, mac}}, Kind: kind}
}

// site is a network, and an eye that sweeps it every half an hour.
type site struct {
	t    *testing.T
	m    Mark
	now  time.Time
	who  []Answer
	gate byte // the last number of the gateway's address
}

func home(t *testing.T) *site {
	return &site{t: t, now: start, gate: 1, who: []Answer{at(1, 1, Gear), at(10, 10, Gear), at(11, 11, Fixed), at(12, 12, Other), at(13, 13, Other)}}
}

func (s *site) sweep(who []Answer) (counted, changed bool) {
	s.now = s.now.Add(30 * time.Minute)
	return s.m.Learn(Sweep{Started: s.now, Answers: who, Gateways: []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, s.gate})}})
}

func (s *site) stay(d time.Duration, who []Answer) (counted, changed int) {
	for range int(d / (30 * time.Minute)) {
		c, x := s.sweep(who)
		if c {
			counted++
		}
		if x {
			changed++
		}
	}
	return counted, changed
}

func macs(all []Neighbor) (out []byte) {
	for _, n := range all {
		out = append(out, n.MAC[5])
	}
	return out
}

func (s *site) gates() (out []byte) {
	for _, g := range s.m.Gateways {
		if g.Sure {
			out = append(out, g.MAC[5])
		}
	}
	slices.Sort(out)
	return out
}

// The first gateway counts at once, and members after a day. After that, the eye doesn't get anything new as long as nothing changes.
func TestANewEye(t *testing.T) {
	t.Parallel()
	s := home(t)
	if counted, changed := s.sweep(s.who); !counted || !changed || !slices.Equal(s.gates(), []byte{1}) || len(s.m.Members) != 0 {
		t.Fatalf("after the first sweep: %v, %v, %+v", counted, changed, s.m)
	}
	if _, changed := s.stay(23*time.Hour, s.who); changed != 0 || len(s.m.Members) != 0 {
		t.Errorf("within a day: %d changes, members %v", changed, macs(s.m.Members))
	}
	if _, changed := s.stay(30*day, s.who); changed != 1 || !slices.Equal(macs(s.m.Members), []byte{1, 10, 11, 12, 13}) {
		t.Errorf("a month later: %d changes, members %v", changed, macs(s.m.Members))
	}
}

// Whatever the eye sees elsewhere, and for however long, changes nothing. Neither does silence.
func TestNothingIsLearnedElsewhere(t *testing.T) {
	t.Parallel()
	strangers := []Answer{at(1, 201, Gear), at(10, 210, Gear), at(11, 211, Fixed), at(12, 212, Other), at(13, 213, Other)}
	for name, who := range map[string][]Answer{
		"strangers": strangers, "nobody": nil,
		"two members have come along": append(slices.Clone(strangers), at(20, 12, Other), at(21, 13, Other)),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := home(t)
			s.stay(3*day, s.who)
			gates, members, clock := s.gates(), macs(s.m.Members), s.m.Counted
			if counted, changed := s.stay(30*day, who); counted != 0 || changed != 0 || !slices.Equal(s.gates(), gates) || !slices.Equal(macs(s.m.Members), members) || s.m.Counted != clock {
				t.Errorf("a month abroad: %d counted, %d changes, %+v", counted, changed, s.m)
			}
			if counted, _ := s.sweep(s.who); !counted || s.m.Counted-clock > longestGap {
				t.Errorf("home again: counted %v, and the clock went on by %v", counted, s.m.Counted-clock)
			}
		})
	}
}

// With a new gateway, the others prove that it's the same network. The old one is kept for a week.
func TestANewGateway(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.stay(3*day, s.who)
	next := append([]Answer{at(1, 2, Gear)}, s.who[1:]...)
	if counted, changed := s.sweep(next); !counted || changed || !slices.Equal(s.gates(), []byte{1}) {
		t.Fatalf("at once, it has %v", s.gates())
	}
	if counted, changed := s.stay(time.Hour, next); counted != 2 || changed != 1 || !slices.Equal(s.gates(), []byte{1, 2}) {
		t.Fatalf("after an hour, it has %v", s.gates())
	}
	s.stay(6*day, next)
	if !slices.Equal(s.gates(), []byte{1, 2}) {
		t.Errorf("after six days it has %v", s.gates())
	}
	s.stay(2*day, next)
	if !slices.Equal(s.gates(), []byte{2}) {
		t.Errorf("after eight days it has %v", s.gates())
	}
}

// If too few others are there, a new gateway can be anybody's.
func TestANewGatewayAndFewOthers(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.who = s.who[:3]
	s.stay(3*day, s.who)
	if counted, changed := s.stay(30*day, append([]Answer{at(1, 2, Gear)}, s.who[1:]...)); counted != 0 || changed != 0 {
		t.Errorf("%d counted, and it has %v", counted, s.gates())
	}
}

// Some can't be a gateway that proves anything, and no member either.
func TestWhoProvesNothing(t *testing.T) {
	t.Parallel()
	s := home(t)
	virtual, phone := at(1, 1, Gear), at(14, 14, Portable)
	virtual.Common = true
	s.who[0] = virtual
	s.who = append(s.who, phone, at(20, 20, Gear), at(21, 20, Gear), at(22, 20, Gear), at(23, 20, Gear))
	s.stay(3*day, s.who)
	if len(s.m.Gateways) != 0 || !slices.Equal(macs(s.m.Members), []byte{10, 11, 12, 13}) {
		t.Errorf("gateways %v, members %v", s.gates(), macs(s.m.Members))
	}
	hotspot := home(t)
	hotspot.who[0].Kind = Portable
	if hotspot.sweep(hotspot.who); len(hotspot.m.Gateways) != 0 {
		t.Error("a phone is the gateway")
	}
}

// Without a gateway that proves anything, the first day begins anew if others are there suddenly. Once there are members, it never does.
func TestTheFirstDay(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.gate = 99 // nobody's
	s.stay(20*time.Hour, s.who)
	strangers := []Answer{at(10, 210, Gear), at(11, 211, Gear), at(12, 212, Gear)}
	s.stay(20*time.Hour, strangers)
	if s.m.Proves() {
		t.Errorf("after less than a day in either, it has %+v", s.m.Members)
	}
	s.stay(5*time.Hour, strangers)
	if !slices.Equal(macs(s.m.Members), []byte{210, 211, 212}) {
		t.Errorf("after a day: %v", macs(s.m.Members))
	}
	if counted, _ := s.stay(30*day, s.who); counted != 0 {
		t.Errorf("%d sweeps from elsewhere have counted", counted)
	}
}

// A sweep that arrives late changes nothing any more, wherever it's from.
func TestALateSweep(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.stay(3*day, s.who)
	late := Sweep{Started: s.now.Add(-time.Hour), Answers: append([]Answer{at(1, 7, Gear)}, s.who...), Gateways: []netip.Addr{netip.AddrFrom4([4]byte{192, 0, 2, 1})}}
	if counted, changed := s.m.Learn(late); counted || changed || !slices.Equal(s.gates(), []byte{1}) {
		t.Errorf("it has counted, and there's %v", s.gates())
	}
}

// If nearly everybody goes at once, the members stay: with fewer than three, there would be none that prove anything.
func TestMembersAreNeverTooFew(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.stay(3*day, s.who)
	s.stay(20*day, s.who[:2])
	if len(s.m.Members) < Enough {
		t.Errorf("members %v", macs(s.m.Members))
	}
}

// Of many, those are members who are there at night too, gear and servers first.
func TestWhoIsChosen(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.who = s.who[:1]
	for i := range byte(40) {
		s.who = append(s.who, at(50+i, 50+i, Other))
	}
	s.who = append(s.who, at(100, 100, Fixed))
	for range 5 * 48 {
		who := s.who
		if h := s.now.Add(30 * time.Minute).Hour(); h < 6 || h >= 20 {
			who = append(slices.Clone(s.who[:1]), s.who[11:]...) // ten are switched off at night
		}
		s.sweep(who)
	}
	got := macs(s.m.Members)
	if len(got) != MostMembers || !slices.Contains(got, 1) || !slices.Contains(got, 100) {
		t.Errorf("members %v", got)
	}
	for i := range byte(10) {
		if slices.Contains(got, 50+i) {
			t.Errorf("%d is off at night, and a member", 50+i)
		}
	}
}

// A random year: devices come and go, the gateway is replaced, and now and then the eye is elsewhere. Nobody from there ever gets in, and nearly
// all sweeps at home count. It begins at home: the first network that an eye is in is always taken for its own.
func TestARandomYear(t *testing.T) {
	t.Parallel()
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // it has to be the same each time
		s := home(t)
		for i := range byte(20) {
			s.who = append(s.who, at(30+i, 30+i, Other))
		}
		next, athome, missed := byte(60), 0, 0
		for d := range 365 {
			if r.IntN(20) == 0 && d > 0 {
				var strangers []Answer
				for i := range byte(5 + r.IntN(20)) {
					strangers = append(strangers, at(1+i, 200+i, Other+Kind(r.IntN(3))))
				}
				s.stay(time.Duration(1+r.IntN(9*24))*time.Hour, strangers)
			}
			if next < 190 && r.IntN(4) == 0 {
				i := r.IntN(len(s.who))
				s.who[i] = at(s.who[i].IP.As4()[3], next, s.who[i].Kind)
				next++
			}
			for range 48 {
				who := slices.DeleteFunc(slices.Clone(s.who), func(Answer) bool { return r.IntN(5) == 0 })
				athome++
				if counted, _ := s.sweep(who); !counted {
					missed++
				}
			}
			for _, n := range append(macs(s.m.Members), s.gates()...) {
				if n >= 200 {
					t.Fatalf("seed %d, day %d: the stranger %d is known, among members %v and gateways %v", seed, d, n, macs(s.m.Members), s.gates())
				}
			}
		}
		if missed*100 > athome {
			t.Errorf("seed %d: %d of %d sweeps at home didn't count", seed, missed, athome)
		}
	}
}

// An eye that's elsewhere from the start takes that network for its own, and learns nothing at home. Somebody has to say so.
func TestElsewhereFromTheStart(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.stay(2*day, []Answer{at(1, 201, Gear), at(10, 210, Gear), at(11, 211, Gear), at(12, 212, Gear)})
	if counted, changed := s.stay(30*day, s.who); counted != 0 || changed != 0 || !slices.Equal(s.gates(), []byte{201}) {
		t.Errorf("%d counted, %d changes, gateways %v", counted, changed, s.gates())
	}
}

// Between two sweeps that say what everybody is, they stay what they were, and a phone that has come meanwhile is never a member.
func TestKindsAreOnlyAskedForNowAndThen(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.who = append(s.who, at(14, 14, Portable), at(15, 15, Portable))
	asked := 0
	for range 3 * 48 {
		who := slices.Clone(s.who)
		s.m.At = s.m.At.In(time.FixedZone("elsewhere", 3600)) // as the database gives it back
		if s.m.Asks(s.now.Add(30 * time.Minute)) {
			asked++
		} else {
			for i := range who[1:] {
				who[1+i].Kind = Unknown
			}
		}
		s.sweep(who)
	}
	if asked < 12 || asked > 13 || !slices.Equal(macs(s.m.Members), []byte{1, 10, 11, 12, 13}) {
		t.Errorf("asked %d times, members %v", asked, macs(s.m.Members))
	}
	for _, k := range s.m.Known {
		if k.MAC[5] == 11 && k.Kind != Fixed {
			t.Errorf("the server is %d now", k.Kind)
		}
	}
}

// The eye has just come home, and its host still names the gateway from elsewhere for a moment. A printer at home has that address.
func TestTheGatewayFromElsewhere(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.stay(3*day, s.who)
	s.gate = 11
	s.sweep(s.who)
	s.gate = 1
	s.stay(day, s.who)
	if len(s.m.Gateways) != 1 || !slices.Equal(s.gates(), []byte{1}) {
		t.Errorf("gateways %+v", s.m.Gateways)
	}
}

// Without a gateway, one or two who are always there prove nothing. So they don't become members, and it goes on learning.
func TestTwoAreNotEnough(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.gate = 99 // nobody's
	turns := func(n int) []Answer {
		return []Answer{at(10, 10, Gear), at(11, 11, Fixed), at(byte(50+n%3), byte(50+n%3), Other)}
	}
	s.sweep(append(turns(0), turns(1)[2], turns(2)[2])) // so that each of the next ones has three who are known
	counted := 0
	for n := range 5 * 48 {
		if c, _ := s.sweep(turns(n)); c {
			counted++
		}
	}
	if counted != 5*48 || s.m.Counted < 4*day {
		t.Errorf("%d of them counted, %v long", counted, s.m.Counted)
	}
	if n := len(s.m.Members); n > 0 && n < Enough {
		t.Errorf("members %v", macs(s.m.Members))
	}
	if counted, _ := s.stay(3*day, s.who); counted < 2*48 || !s.m.Proves() {
		t.Errorf("once enough are there, %d sweeps count, members %v", counted, macs(s.m.Members))
	}

	// The same after somebody has deleted devices, so that only two members are left.
	s.m.Members, s.m.Known = s.m.Members[:2], s.m.Known[:2]
	if s.stay(3*day, s.who); !s.m.Proves() {
		t.Errorf("after a deletion, members %v", macs(s.m.Members))
	}
}

// Somebody deletes devices, so that only two members are left, and no gateway proves the network. Others take their places with the next sweep, and
// not a day later: until then, any network would be taken for this one.
func TestAfterADeletionOthersAreChosenAtOnce(t *testing.T) {
	t.Parallel()
	s := home(t)
	s.gate = 99 // nobody's
	s.who = append(s.who, at(14, 14, Other), at(15, 15, Other))
	s.stay(3*day, s.who)
	s.m.Members, s.m.Chosen = s.m.Members[:2], s.m.Counted
	if s.m.Proves() {
		t.Fatal("two prove it")
	}
	if counted, changed := s.sweep(s.who); !counted || !changed || !s.m.Proves() {
		t.Errorf("counted %v, changed %v, members %v", counted, changed, macs(s.m.Members))
	}
}
