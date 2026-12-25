package rules

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

var start = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=100000 go test -run TestProperty ./internal/notifier/rules
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

func fromEnv(t *testing.T, name string, def int) int {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// moment is one look in a story, with when each thing that it found was last seen.
type moment struct {
	at    time.Time
	found map[string]time.Time
}

// isNew says whether something is new at the last look of a story, going by the words that explain
// it: it was never there before, or it had been gone for a day, and somebody had looked all that time.
func isNew(story []moment, what string) bool {
	last := len(story) - 1
	seen := -1
	for i := range last {
		if _, ok := story[i].found[what]; ok {
			seen = i
		}
	}
	if seen < 0 {
		return true
	}
	return seen < last-1 && story[last-1].at.Sub(story[seen+1].at) >= 24*time.Hour
}

// Whatever comes and goes, and however irregularly somebody looks, people are told what the words
// say: about each new match once, or as long as it's still seen, once in each interval.
func TestPropertyWhoIsTold(t *testing.T) {
	t.Parallel()
	offset := fromEnv(t, seedOffset, 0)
	for i := range fromEnv(t, seedRounds, 2000) {
		seed := offset + i
		r := rand.New(rand.NewPCG(uint64(seed), 0)) //nolint:gosec // a test has to be repeatable
		l := look{mode: []Mode{New, EveryTime}[r.IntN(2)], repeat: time.Duration(1+r.IntN(48)) * time.Hour}
		names := []string{"a", "b", "c"}
		ignored := netip.MustParseAddr("192.0.2.3") // that's c
		if r.IntN(2) == 0 {
			l.ignored = []Ignored{{IP: ignored}}
		}
		var story []moment
		have, told := map[key]known{}, map[string]time.Time{}
		now := start
		for n := range 2 + r.IntN(40) {
			now = now.Add([]time.Duration{time.Minute, time.Hour, 11 * time.Hour, 24 * time.Hour, 70 * time.Hour}[r.IntN(5)] + time.Duration(r.IntN(1000)))
			m := moment{now, map[string]time.Time{}}
			var found []Match
			for i, name := range names {
				if r.IntN(3) == 0 {
					continue
				}
				m.found[name] = now.Add(-time.Duration(r.IntN(100)) * time.Hour)
				one := Match{DeviceID: name, IP: netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), LastSeen: m.found[name]}
				for range 1 + r.IntN(2) { // sometimes twice
					found = append(found, one)
				}
			}
			story = append(story, m)
			l.now = now
			tell, next := l.decide(have, found)
			var got, want []string
			for _, m := range tell {
				got = append(got, m.DeviceID)
			}
			for _, name := range names {
				last, ok := m.found[name]
				if !ok {
					continue
				}
				if fresh := isNew(story, name); fresh || l.mode == EveryTime && now.Sub(told[name]) >= l.repeat && last.After(told[name]) {
					told[name] = now
					if n > 0 && (name != "c" || l.ignored == nil) {
						want = append(want, name)
					}
				}
			}
			if !slices.Equal(got, want) {
				t.Fatalf("look %d in mode %s, every %s: told about %v, want %v\n%v\nto see this again: %s=%d %s=1", n, l.mode, l.repeat, got, want, story, seedOffset, seed, seedRounds)
			}
			// Nothing piles up, and what's there is remembered as such.
			for k, v := range next {
				if _, there := m.found[k.device]; there != v.Gone.IsZero() || v.Told.IsZero() {
					t.Fatalf("%s is remembered as %v, to see this again: %s=%d %s=1", k.device, v, seedOffset, seed, seedRounds)
				}
			}
			have, l.before = next, now
		}
	}
}

func TestDecideAfterAnOutage(t *testing.T) {
	t.Parallel()
	m := Match{DeviceID: "a"}
	first := look{mode: New, now: start}
	tell, have := first.decide(nil, []Match{m})
	if len(tell) != 0 || len(have) != 1 {
		t.Fatalf("at the start, it told about %v, and knows %v", tell, have)
	}
	// Nobody looked for a week.
	week := look{mode: New, before: start, now: start.Add(7 * 24 * time.Hour)}
	if tell, _ := week.decide(have, []Match{m, {DeviceID: "b"}}); len(tell) != 1 || tell[0].DeviceID != "b" {
		t.Errorf("after the outage, it told about %v, want only what's new", tell)
	}
	// Another search starts over.
	if tell, next := (look{mode: New, now: start.Add(time.Hour)}).decide(have, []Match{{DeviceID: "c"}}); len(tell) != 0 || len(next) != 1 {
		t.Errorf("another search told about %v, and knows %v", tell, next)
	}
}

func TestSplit(t *testing.T) {
	t.Parallel()
	ip, lan, lab := netip.MustParseAddr, indexer.Ref{ID: "lan"}, indexer.Ref{ID: "lab"}
	both := []address{{ip("192.0.2.1"), lan}, {ip("2001:db8::1"), lan}}
	service := Match{DeviceID: "d", Place: "x", Port: 22, IP: ip("192.0.2.1"), Space: lan}
	overheard := Match{DeviceID: "d", Place: "y", Port: 80, IP: ip("192.0.2.1"), Space: lan, anywhere: both}
	device := Match{DeviceID: "d", IP: ip("192.0.2.1"), Space: lan, anywhere: both}
	// Somebody else, who has the same address at another site.
	elsewhere := Match{DeviceID: "e", Place: "x", Port: 22, IP: ip("192.0.2.1"), Space: lab}
	for what, tt := range map[string]struct {
		ignored Ignored
		want    string // which of the four are ignored
	}{
		"one port":              {Ignored{ip("192.0.2.1"), 22, ""}, "[true false false true]"},
		"every port":            {Ignored{ip("192.0.2.1"), 0, ""}, "[true true true true]"},
		"another address":       {Ignored{ip("192.0.2.2"), 0, ""}, "[false false false false]"},
		"the device's other IP": {Ignored{ip("2001:db8::1"), 0, ""}, "[false true true false]"},
		"a port that's shut":    {Ignored{ip("192.0.2.1"), 23, ""}, "[false false false false]"},
		"one port at one site":  {Ignored{ip("192.0.2.1"), 22, "lan"}, "[true false false false]"},
		"and at the other":      {Ignored{ip("192.0.2.1"), 22, "lab"}, "[false false false true]"},
		"every port at a site":  {Ignored{ip("192.0.2.1"), 0, "lan"}, "[true true true false]"},
	} {
		var got []bool
		for _, m := range []Match{service, overheard, device, elsewhere} {
			_, left := Split([]Match{m}, []Ignored{tt.ignored})
			got = append(got, len(left) == 1)
		}
		if fmt.Sprint(got) != tt.want {
			t.Errorf("%s: %v, want %s", what, got, tt.want)
		}
	}
	// Nothing is ignored just because nobody knows its address.
	if counted, _ := Split([]Match{{DeviceID: "d"}}, []Ignored{{IP: ip("192.0.2.1")}}); len(counted) != 1 {
		t.Error("a device without an address is ignored")
	}
}

// Before, a match didn't have its address space in its name. Those from then aren't news now.
func TestDecideKnowsFormerPlaces(t *testing.T) {
	t.Parallel()
	d := indexer.Document{DeviceID: "d", Bindings: []indexer.DocumentBinding{
		{IP: "192.0.2.1", Space: indexer.Ref{ID: "lan", Name: "LAN"}}, {IP: "192.0.2.1", Space: indexer.Ref{ID: "lab", Name: "Lab"}},
	}}
	at := func(space string) Match {
		return service(d, indexer.Service{Port: 22, Transport: "tcp", Source: "active", IP: "192.0.2.1", SpaceID: space})
	}
	old := at("")
	if old.Place != "22/tcp 192.0.2.1" || old.Space.ID != "" {
		t.Errorf("without an address space, it's at %q in %v", old.Place, old.Space)
	}
	_, have := look{mode: New, now: start}.decide(nil, []Match{old})
	l := look{mode: New, before: start, now: start.Add(time.Minute)}
	tell, have := l.decide(have, []Match{at("lan")})
	if len(tell) != 0 || have[key{"d", "22/tcp 192.0.2.1 lan"}].Told != start {
		t.Errorf("it told about %v, and knows %v", tell, have)
	}
	// A day later, the old name is forgotten. The same address in the other one is something else.
	l.before, l.now = l.now, l.now.Add(25*time.Hour)
	_, have = l.decide(have, []Match{at("lan")})
	l.before, l.now = l.now, l.now.Add(time.Minute)
	tell, have = l.decide(have, []Match{at("lan"), at("lab")})
	if len(tell) != 1 || tell[0].Space != (indexer.Ref{ID: "lab", Name: "Lab"}) || len(have) != 2 {
		t.Errorf("then it told about %v, and knows %v", tell, have)
	}
}
