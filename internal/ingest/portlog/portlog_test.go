package portlog

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	up      = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP
	down    = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN
	tested  = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_TESTING
	missing = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_NOT_PRESENT
	on      = envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP
	off     = envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_DOWN
)

var noon = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func at(m float64) time.Time { return noon.Add(time.Duration(m * float64(time.Minute))) }

// a story is what a switch says over time, and what's made of it. Times are in minutes from noon.
type story struct {
	started float64
	states  map[string]State
	before  time.Time
	liar    bool
	news    []string
}

func newStory(started float64) *story { return &story{started: started, states: map[string]State{}} }

// port is what a switch says of one port: its state, and when it says that it has changed. nil is for not
// saying anything, and never for 0.
func port(name string, s envelopev1.InterfaceOperStatus, changed any) func(*story) Said {
	return func(y *story) Said {
		p := Said{Port: name, Status: s, Admin: on}
		switch m := changed.(type) {
		case string:
			p.LastChange = proto.Uint32(0)
		case int:
			p.LastChange = proto.Uint32(uint32(at(float64(m)).Sub(at(y.started)) / tick)) //nolint:gosec // it's after the start
		}
		return p
	}
}

const never = "never"

func (y *story) read(m float64, ports ...func(*story) Said) {
	r := Reading{Began: at(m), Ended: at(m).Add(10 * time.Second), Before: y.before, Liar: y.liar}
	r.Clock = ReadClock(&envelopev1.SnmpInterfacesRows{UpTime: proto.Uint32(uint32(at(m).Add(8*time.Second).Sub(at(y.started)) / tick)), UpTimeReadAfter: proto.Uint32(8000)}, r.Began, r.Ended) //nolint:gosec // it's after the start
	for _, p := range ports {
		r.Ports = append(r.Ports, p(y))
	}
	out := r.Take(y.states)
	stored := map[string]bool{}
	for _, s := range out.States {
		if stored[s.Port] {
			y.news = append(y.news, s.Port+" is stored twice") // which Postgres refuses
		}
		stored[s.Port] = true
		y.states[s.Port] = s
	}
	for _, c := range out.Changes {
		y.news = append(y.news, fmt.Sprintf("%s %s %s", c.Port, map[What]string{CameUp: "up", WentDown: "down", SwitchedOn: "on", SwitchedOff: "off"}[c.What], span(Span{After: c.After, By: c.By})))
	}
	y.before, y.liar = r.Began, out.Liar
}

// span is a span in minutes from noon.
func span(s Span) string {
	minutes := func(t time.Time) string {
		return strconv.FormatFloat(t.Sub(noon).Round(6*time.Second).Minutes(), 'f', -1, 64)
	}
	switch {
	case s.After.IsZero():
		return strings.TrimSpace(fmt.Sprintf("since %s at least %s", minutes(s.By), s.Basis))
	case s.By.Sub(s.After) <= 10*time.Second:
		return "at " + minutes(s.By)
	}
	return minutes(s.After) + " to " + minutes(s.By)
}

func (y *story) want(t *testing.T, name string, link Link, since string) {
	t.Helper()
	if s := y.states[name]; s.Link != link || span(s.Since) != since {
		t.Errorf("%s is %s %s, want %s %s", name, s.Link, span(s.Since), link, since)
	}
}

func TestSinceWhen(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	t.Run("the first reading", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -60), port("b", down, never), port("c", down, -10*day+5), port("d", down, nil), port("e", up, -10*day+60))
		y.want(t, "a", Down, "at -60")
		y.want(t, "b", Down, "since -14398.6 at least start")
		y.want(t, "c", Down, "since -14393.6 at least start")
		y.want(t, "d", Down, "since 0.2 at least first")
		// The clock of a switch can be off by a minute or so in 10 days.
		y.want(t, "e", Up, "-14341.4 to -14338.6")
		if len(y.news) != 0 {
			t.Errorf("the news are %q", y.news)
		}
	})
	t.Run("a change", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", up, -60), port("b", up, nil))
		y.read(15, port("a", down, 7), port("b", down, nil))
		y.want(t, "a", Down, "at 7")
		y.want(t, "b", Down, "0 to 15.2")
		y.read(30, port("a", down, 7), port("b", down, nil))
		y.want(t, "a", Down, "at 7")
		y.want(t, "b", Down, "0 to 15.2")
		if got := strings.Join(y.news, ", "); got != "a down at 7, b down 0 to 15.2" {
			t.Errorf("the news are %q", got)
		}
	})
	t.Run("somebody was there for a moment", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -5000), port("b", up, -10))
		y.read(15, port("a", down, 11), port("b", up, -10))
		y.want(t, "a", Down, "at 11")
		if got := strings.Join(y.news, ", "); got != "a down at 11" {
			t.Errorf("the news are %q", got)
		}
	})
	t.Run("a change right after the state was read", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", up, -60))
		y.read(15, func(y *story) Said {
			p := port("a", up, 15)(y)
			*p.LastChange += 300 // 3 seconds after the reading began, and the clock is read after 8
			return p
		})
		y.want(t, "a", Up, "at -60")
		y.read(30, func(y *story) Said {
			p := port("a", down, 15)(y)
			*p.LastChange += 300
			return p
		})
		y.want(t, "a", Down, "at 15.1") // 15.05
		if len(y.news) != 1 {
			t.Errorf("the news are %q", y.news)
		}
	})
	t.Run("a restart", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -5000), port("b", down, nil), port("c", up, -60), port("d", up, -60), port("e", down, never))
		y.started = 7
		// It says nothing about a port that was down before and after. The others are as they are.
		y.read(15, port("a", down, never), port("b", down, never), port("c", up, 9), port("d", down, never), port("e", down, 8))
		y.want(t, "a", Down, "-5000.5 to -4999.5")
		y.want(t, "b", Down, "since 0.2 at least first")
		y.want(t, "c", Up, "at -60")
		y.want(t, "d", Down, "0 to 7")
		y.want(t, "e", Down, "since -14398.6 at least start")
		// An hour later, that's something else.
		y.read(75, port("a", down, 70), port("b", down, never), port("c", up, 9), port("d", down, never), port("e", down, 8))
		y.want(t, "a", Down, "at 70")
		if got := strings.Join(y.news, ", "); got != "d down 0 to 7, a down at 70" {
			t.Errorf("the news are %q", got)
		}
	})
	t.Run("a switch that has 0 for everything", func(t *testing.T) {
		t.Parallel()
		y := newStory(-100 * day)
		y.read(0, port("a", down, never), port("b", up, never))
		y.want(t, "a", Down, "since 0.2 at least first")
		y.read(15, port("a", up, never), port("b", up, never))
		y.want(t, "a", Up, "0 to 15.2")
		if y.liar {
			t.Error("it's a liar, although it says nothing")
		}
	})
	t.Run("a switch that doesn't note changes", func(t *testing.T) {
		t.Parallel()
		y := newStory(-100 * day)
		y.read(0, port("a", down, -50*day), port("b", up, -50*day), port("c", down, never))
		y.want(t, "c", Down, "since -143985.6 at least start")
		y.read(15, port("a", down, -50*day), port("b", down, -50*day), port("c", down, never))
		if !y.liar {
			t.Error("it's believed")
		}
		y.want(t, "a", Down, "since 0.2 at least first")
		y.want(t, "b", Down, "0 to 15.2")
		y.want(t, "c", Down, "since 0.2 at least first")
		y.read(30, port("a", down, 20), port("b", down, 20), port("c", down, 20))
		y.want(t, "a", Down, "since 0.2 at least first")
	})
	t.Run("a switch that always says now", func(t *testing.T) {
		t.Parallel()
		y := newStory(-100 * day)
		for m := 0; m < 100; m += 15 {
			y.read(float64(m), port("a", down, m-1), port("b", down, m-1), port("c", down, m-1), port("d", down, m-1), port("e", up, m-1))
		}
		y.want(t, "a", Down, "since 0.2 at least first")
		if !y.liar || len(y.news) != 0 {
			t.Errorf("it's believed, and the news are %q", y.news)
		}
	})
	t.Run("a port that's gone for a while", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		all := []func(*story) Said{port("a", down, -5000), port("b", up, -60), port("c", down, -60)}
		y.read(0, all...)
		y.read(15, all...)
		y.read(30, all[2])
		y.read(45, all[2])
		if m := y.states["a"].Missing; !m.Equal(at(15)) {
			t.Errorf("it's missing since %v", m)
		}
		y.read(60, port("a", down, -5000), port("b", down, nil), all[2])
		y.want(t, "a", Down, "-5000.5 to -4999.5")
		y.want(t, "b", Down, "15 to 60.2")
		if s := y.states["a"]; !s.Missing.IsZero() {
			t.Errorf("it's still missing: %v", s)
		}
		// After days, it can be another module.
		y.read(75, all[2])
		y.read(75+2*day, port("a", down, nil), port("b", up, nil), all[2])
		y.want(t, "a", Down, "-5000.5 to 2955.2")
		y.want(t, "b", Up, "60 to 2955.2")
	})
	t.Run("a port without its transceiver", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -5000), port("b", up, -10))
		y.read(15, port("a", missing, 10), port("b", up, -10))
		y.want(t, "a", Down, "-5000.5 to -4999.5")
		y.read(30, port("a", missing, 10), port("b", up, -10))
		y.want(t, "a", Down, "-5000.5 to -4999.5")
		y.read(45, port("a", missing, 40), port("b", up, -10))
		y.want(t, "a", Down, "at 40")
	})
	t.Run("a gap", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", up, -60), port("b", up, -60))
		// The state couldn't be read, and then the rest.
		y.read(15, port("a", 0, nil), port("b", down, nil))
		y.want(t, "a", Up, "at -60")
		y.want(t, "b", Down, "0 to 15.2")
		y.read(30, port("a", up, -60), port("b", down, 5))
		y.want(t, "b", Down, "at 5") // now it's known better
		if len(y.news) != 1 {
			t.Errorf("the news are %q", y.news)
		}
	})
}

// Somebody could have used a port for weeks while nobody read its switch. Then it isn't free since before that.
func TestLongWithoutAReading(t *testing.T) {
	t.Parallel()
	const day, gap = 24 * 60, 60 * 24 * 60
	first := func(y *story, name string) string { return span(Span{By: y.states[name].FirstRead}) }
	t.Run("the switch doesn't say when ports change", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, nil), port("b", up, nil), port("c", down, nil), port("d", down, nil))
		y.read(day-1, port("a", down, nil), port("b", up, nil), port("c", down, nil), port("d", down, nil))
		y.want(t, "a", Down, "since 0.2 at least first") // a day is no long time
		y.read(gap, port("a", down, nil), port("b", down, nil), port("c", tested, nil), port("d", 0, nil))
		y.want(t, "a", Down, "since 86400.2 at least first")
		y.want(t, "b", Down, "1439 to 86400.2") // that's known
		// These two didn't say how they are, and the next reading has none of that long time before it.
		y.read(gap+15, port("a", down, nil), port("b", down, nil), port("c", down, nil), port("d", down, nil))
		y.want(t, "c", Down, "since 86400.2 at least first")
		y.want(t, "d", Down, "since 86415.2 at least first")
		if want := []string{"b down 1439 to 86400.2"}; !slices.Equal(y.news, want) {
			t.Errorf("the news are %q, want %q", y.news, want)
		}
	})
	t.Run("the switch has started since", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -60), port("b", down, -60), port("c", up, -60))
		y.started = gap - 5*day
		y.read(gap, port("a", down, gap-5*day+1), port("b", down, gap-day), port("c", down, gap-5*day+1))
		// It was in that state when the switch started, and before that, nobody knows.
		y.want(t, "a", Down, "-60 to 79201.7")
		y.want(t, "b", Down, "84959.9 to 84960.1")
		y.want(t, "c", Down, "0 to 79201.7")
		if want := []string{"b down 84959.9 to 84960.1", "c down 0 to 79201.7"}; !slices.Equal(y.news, want) {
			t.Errorf("the news are %q, want %q", y.news, want)
		}
	})
	t.Run("the switch can tell", func(t *testing.T) {
		t.Parallel()
		y := newStory(-10 * day)
		y.read(0, port("a", down, -60), port("b", down, -60), port("c", up, -60), port("d", down, -60), port("e", down, -60))
		y.read(gap, port("a", down, -60), port("b", down, 5*day), port("c", down, 5*day), port("d", missing, 5*day), port("e", down, nil))
		y.want(t, "a", Down, "at -60")
		y.want(t, "b", Down, "7192.1 to 7207.9") // somebody was there
		y.want(t, "c", Down, "7192.1 to 7207.9")
		y.want(t, "d", Down, "7192.1 to 7207.9") // it could have been in use before somebody took out its transceiver
		y.want(t, "e", Down, "-60 to 86400.2")
		// But all of that is only its word.
		for _, name := range []string{"a", "b", "c", "d", "e"} {
			if got := first(y, name); got != "since 86400.2 at least" {
				t.Errorf("%s has been watched %s", name, got)
			}
		}
	})
}

// Some switches never note a change for some of their ports. What was seen beats that, also after nobody has looked for days.
func TestSeenAndSaidOtherwise(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	// It says that a has been the way it is for 200 days, whatever it does. b is there so that it says anything at all.
	says := func(s envelopev1.InterfaceOperStatus) []func(*story) Said {
		return []func(*story) Said{port("a", s, -200*day), port("b", down, -60)}
	}
	saysNothing := []func(*story) Said{port("a", down, nil), port("b", down, nil)}
	states := []func(*story) Said{port("a", 0, nil), port("b", 0, nil)}
	begin := func() *story {
		y := newStory(-300 * day)
		y.read(0, says(up)...)
		return y
	}
	t.Run("caught before the gap", func(t *testing.T) {
		t.Parallel()
		y := begin()
		y.read(15, saysNothing...) // it had no time to say when
		y.want(t, "a", Down, "0 to 15.2")
		y.read(30, says(down)...)
		y.want(t, "a", Down, "0 to 15.2")
		if !y.liar {
			t.Error("nobody noticed that it can't be so")
		}
		y.want(t, "b", Down, "since 0.2 at least first") // that was only its word, too
		y.read(30+3*day, says(down)...)
		y.want(t, "a", Down, "0 to 4350.2")
		y.read(45+3*day, says(down)...)
		y.want(t, "a", Down, "0 to 4350.2")
		// It gets another chance after an upgrade, and what was seen is still known.
		y.liar = false
		y.read(60+6*day, says(down)...)
		y.want(t, "a", Down, "0 to 8700.2")
		y.read(75+6*day, says(down)...)
		y.want(t, "a", Down, "0 to 8700.2")
		if !y.liar {
			t.Error("it's believed again")
		}
	})
	t.Run("it only says so after the gap", func(t *testing.T) {
		t.Parallel()
		y := begin()
		y.read(15, saysNothing...)
		y.read(15+3*day, saysNothing...)
		y.want(t, "a", Down, "0 to 4335.2")
		y.read(30+3*day, says(down)...)
		y.want(t, "a", Down, "0 to 4335.2")
	})
	t.Run("caught long after it was seen", func(t *testing.T) {
		t.Parallel()
		y := newStory(0)
		y.read(5, port("a", up, nil), port("b", down, nil))
		// It says that a went down while the switch was starting, which could be so.
		y.read(2*day, port("a", down, 10), port("b", down, 3))
		y.want(t, "a", Down, "5 to 10.3")
		y.read(15+2*day, port("a", down, 10), port("b", up, 3))
		if !y.liar {
			t.Error("nobody noticed that b has changed")
		}
		y.want(t, "a", Down, "5 to 2880.2") // it was up five minutes after the start, and that stays known
	})
	t.Run("without the states for days", func(t *testing.T) {
		t.Parallel()
		y, z := begin(), begin()
		y.read(15, saysNothing...)
		for m := 30; m <= 30+3*day; m += day / 2 {
			y.read(float64(m), states...)
			z.read(float64(m), states...)
		}
		y.read(45+3*day, saysNothing...)
		y.want(t, "a", Down, "0 to 4365.2")
		y.read(60+3*day, says(down)...)
		y.want(t, "a", Down, "0 to 4365.2")
		// The other one was up when somebody last looked, and says at once that it's been down for 200 days.
		z.read(45+3*day, says(down)...)
		z.want(t, "a", Down, "0 to 4365.2")
		z.read(60+3*day, says(down)...)
		z.want(t, "a", Down, "0 to 4365.2")
	})
}

// A switch can answer for weeks without saying how its ports are. Nobody has looked at them then.
func TestWithoutTheStates(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	y := newStory(-10 * day)
	y.read(0, port("a", down, nil), port("b", up, nil))
	for m := 15; m < 60*day; m += day / 2 {
		y.read(float64(m), port("a", 0, nil), port("b", 0, nil))
	}
	for _, name := range []string{"a", "b"} {
		if m := y.states[name].Missing; !m.Equal(at(0)) {
			t.Errorf("nobody has looked at %s since %v", name, m)
		}
	}
	y.read(60*day, port("a", down, nil), port("b", down, nil))
	y.read(60*day+15, port("a", down, nil), port("b", down, nil))
	y.want(t, "a", Down, "since 86400.2 at least first")
	y.want(t, "b", Down, "0 to 86400.2")
	// For less than a day, nothing starts over.
	y.read(60*day+30, port("a", 0, nil), port("b", 0, nil))
	y.read(61*day, port("a", down, nil), port("b", down, nil))
	y.want(t, "a", Down, "since 86400.2 at least first")
	if len(y.news) > 0 {
		t.Errorf("the news are %q", y.news)
	}
}

func TestSwitchedOff(t *testing.T) {
	t.Parallel()
	y := newStory(-1000)
	is := func(admin envelopev1.InterfaceAdminStatus) func(*story) Said {
		return func(*story) Said { return Said{Port: "a", Status: down, Admin: admin} }
	}
	y.read(0, is(on))
	y.read(15, is(off))
	y.read(30, is(0)) // it couldn't be asked
	y.read(45, is(off))
	if s := y.states["a"]; *s.Enabled || span(s.EnabledSince) != "0 to 15.2" || span(s.Since) != "since 0.2 at least first" {
		t.Errorf("it's %+v", s)
	}
	y.read(60, is(on))
	if got := strings.Join(y.news, ", "); got != "a off 0 to 15.2, a on 45 to 60.2" {
		t.Errorf("the news are %q", got)
	}
}

// Some switches have no second clock. If the first one seems to have started 497 days later, it has only started over.
func TestSameStart(t *testing.T) {
	t.Parallel()
	read := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	clock := func(up time.Duration, engine *uint32) Clock {
		return ReadClock(&envelopev1.SnmpInterfacesRows{UpTime: proto.Uint32(uint32(up / tick)), EngineTime: engine}, read, read)
	}
	seconds := func(d time.Duration) *uint32 { return proto.Uint32(uint32(d / time.Second)) }
	up := 3 * time.Hour
	for name, tt := range map[string]struct {
		clock  Clock
		before time.Time
		want   bool
	}{
		"the same":                          {clock(up, nil), read.Add(-up), true},
		"a clock that's a little off":       {clock(up, nil), read.Add(-up - time.Minute), true},
		"a restart":                         {clock(up, nil), read.Add(-100 * 24 * time.Hour), false},
		"the counter has started over":      {clock(up, nil), read.Add(-up - wrap - 30*time.Minute), true},
		"twice":                             {clock(up, nil), read.Add(-up - 2*wrap + 2*time.Hour), true},
		"a day later than that":             {clock(up, nil), read.Add(-up - wrap - 24*time.Hour), false},
		"another clock says it's a restart": {clock(up, seconds(up)), read.Add(-up - wrap), false},
		"another clock has noticed it":      {clock(up, seconds(up+wrap)), read.Add(-up - wrap), true},
		"never read before":                 {clock(up, nil), time.Time{}, false},
		"it doesn't say":                    {Clock{}, read, false},
	} {
		if got := tt.clock.SameStart(tt.before); got != tt.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A clock that has started over still tells how long ago something was at least.
func TestClockThatStartsOver(t *testing.T) {
	t.Parallel()
	const hour = 60 * 60 * 100 // ticks
	rows := func(up uint32, engine *uint32) *envelopev1.SnmpInterfacesRows {
		return &envelopev1.SnmpInterfacesRows{UpTime: &up, EngineTime: engine}
	}
	for name, tt := range map[string]struct {
		rows   *envelopev1.SnmpInterfacesRows
		change uint32
		want   string
		up     time.Duration
	}{
		"never":                     {rows(10*hour, proto.Uint32(36_000)), 9 * hour, "at -60", 10 * time.Hour},
		"without a second one":      {rows(10*hour, nil), 9 * hour, "at -60", 10 * time.Hour},
		"another second one":        {rows(10*hour, proto.Uint32(9_000_000)), 9 * hour, "at -60", 10 * time.Hour},
		"a second one that's reset": {rows(10*hour, proto.Uint32(5)), 9 * hour, "at -60", 10 * time.Hour},
		"once":                      {rows(10*hour, proto.Uint32(36_000+42_949_673)), 9 * hour, "since -60 at least", 10*time.Hour + wrap},
		"before it did":             {rows(10*hour, proto.Uint32(36_000+42_949_673)), 1<<32 - hour, "since -659.9 at least", 10*time.Hour + wrap},
		"twice":                     {rows(10*hour, proto.Uint32(36_000+2*42_949_673)), 0, "since -599.9 at least", 10*time.Hour + 2*wrap},
		"later than now":            {rows(10*hour, nil), 11 * hour, "", 10 * time.Hour},
		"a little later than now":   {rows(10*hour, nil), 10*hour + 200, "at 0", 10 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := ReadClock(tt.rows, noon, noon)
			said := c.changed(&tt.change)
			got := ""
			if said.any {
				got = span(said.span)
			}
			if got != tt.want || !c.Started().Equal(noon.Add(-tt.up)) {
				t.Errorf("it changed %q, want %q; it started %v before", got, tt.want, noon.Sub(c.Started()))
			}
		})
	}
}

// Whatever happens to a switch, and however well it notes that: what's said about its ports is true, as
// far as anybody could know.
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/ingest/portlog
func TestPropertySinceWhen(t *testing.T) {
	t.Parallel()
	number := func(name string, otherwise int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return otherwise
	}
	first := number("PANOPTES_SEED_OFFSET", 0)
	exact, liars := 0, 0
	for seed := first; seed < first+number("PANOPTES_SEED_ROUNDS", 400); seed++ {
		e, l := simulate(t, seed)
		if exact += e; l {
			liars++
		}
		if t.Failed() {
			return
		}
	}
	if exact == 0 || liars == 0 {
		t.Errorf("there were %d exact times and %d liars", exact, liars)
	}
}

func simulate(t *testing.T, seed int) (exact int, liar bool) {
	t.Helper()
	r := rand.New(rand.NewPCG(uint64(seed), 7)) //nolint:gosec // any will do
	const (
		honest = iota
		zero
		silent
		stuck // it notes when it has started, and nothing after that
	)
	kind := r.IntN(4)
	ports := 1 + r.IntN(8)
	type truth struct {
		up      bool
		since   time.Time   // of its last change
		all     []time.Time // of all changes
		settled time.Duration
	}
	now := noon
	started := now.Add(-time.Duration(r.IntN(300*24*60)) * time.Minute)
	was := make([]truth, ports)
	for i := range was {
		was[i].up = r.IntN(2) == 0
		was[i].settled = time.Duration(r.IntN(18*60)) * time.Second
		was[i].since = started.Add(-time.Duration(r.IntN(100000)) * time.Minute)
		if at := started.Add(time.Duration(r.Int64N(int64(now.Sub(started)) + 1))); r.IntN(2) == 0 && at.Sub(started) > settling {
			was[i].since, was[i].all = at, []time.Time{at}
		}
	}
	rate := 1 + float64(r.IntN(161)-80)/1e6 // of its clock
	ticks := func(at time.Time) uint32 { return uint32(float64(at.Sub(started)) * rate / float64(tick)) }

	known := map[string]State{}
	var before time.Time
	var polls []struct {
		at    time.Time
		up    []bool
		notes bool
	}
	var restarts []time.Time
	restarts = append(restarts, started)
	for range 2 + r.IntN(40) {
		// What happens until the next reading.
		next := now.Add(time.Duration(5+r.IntN(20)) * time.Minute)
		if r.IntN(10) == 0 {
			next = now.Add(time.Duration(r.IntN(5*24*60)+30) * time.Minute)
		}
		var events []time.Time
		for range r.IntN(4) {
			events = append(events, now.Add(time.Minute+time.Duration(r.Int64N(int64(next.Sub(now)-2*time.Minute)))))
		}
		slices.SortFunc(events, time.Time.Compare)
		for _, at := range events {
			if r.IntN(12) == 0 {
				started = at
				restarts = append(restarts, at)
				continue
			}
			i := r.IntN(ports)
			// Two changes within a short time, or while it starts, can't be told apart.
			if at.Sub(was[i].since) > 3*slack && at.Sub(started) > settling+slack {
				was[i].up, was[i].since = !was[i].up, at
				was[i].all = append(was[i].all, at)
			}
		}
		now = next

		if liar && r.IntN(12) == 0 {
			liar = false // it runs another version now, and gets another chance
		}
		reading := Reading{Began: now, Ended: now.Add(time.Duration(1+r.IntN(20)) * time.Second), Before: before, Liar: liar}
		take := func() {
			out := reading.Take(known)
			stored := map[string]bool{}
			for _, s := range out.States {
				if stored[s.Port] {
					t.Errorf("seed %d: port %s is stored twice", seed, s.Port)
				}
				known[s.Port], stored[s.Port] = s, true
			}
			liar, before = out.Liar, now
		}
		if len(polls) > 0 && r.IntN(12) == 0 {
			// It answers, and doesn't say how its ports are.
			for i := range was {
				reading.Ports = append(reading.Ports, Said{Port: strconv.Itoa(i)})
			}
			take()
			continue
		}
		notes := kind != silent && r.IntN(8) > 0
		if notes {
			after := reading.Ended.Sub(reading.Began)
			reading.Clock = ReadClock(&envelopev1.SnmpInterfacesRows{UpTime: proto.Uint32(ticks(now.Add(after))), UpTimeReadAfter: proto.Uint32(uint32(after.Milliseconds()))}, reading.Began, reading.Ended) //nolint:gosec // it's short
		}
		poll := struct {
			at    time.Time
			up    []bool
			notes bool
		}{now, nil, notes}
		for i, w := range was {
			p := Said{Port: strconv.Itoa(i), Status: down, Admin: on}
			if w.up {
				p.Status = up
			}
			if notes {
				change := uint32(0)
				switch {
				case kind == zero:
				case w.since.After(started) && kind == honest:
					change = ticks(w.since)
				case now.Sub(started) > w.settled && (w.up || i%2 == 0):
					change = ticks(started.Add(w.settled))
				}
				p.LastChange = &change
			}
			poll.up = append(poll.up, w.up)
			reading.Ports = append(reading.Ports, p)
		}
		polls = append(polls, poll)
		take()
		if liar && kind != stuck {
			t.Errorf("seed %d: a switch that's honest isn't believed", seed)
		}

		for i, w := range was {
			s := known[strconv.Itoa(i)]
			fail := func(what string) {
				t.Errorf("seed %d, kind %d, port %d at %v: %s: it's %s %s by %q (%v to %v), and was so since %v; the switch started %v", seed, kind, i, now, what, s.Link, span(s.Since), s.Since.Basis, s.Since.After, s.Since.By, w.since, started)
			}
			if (s.Link == Up) != w.up {
				fail("that's the wrong state")
			}
			if s.Since.By.After(reading.Ended) || s.Since.After.After(s.Since.By) {
				fail("that can't be")
			}
			// Could anybody know of the last change? Either the port was in another state at the reading before,
			// or the switch had a chance to say so before it started again.
			visible, other := false, false
			for j, p := range polls {
				if j > 0 && p.at.After(w.since) && !polls[j-1].at.After(w.since) && polls[j-1].up[i] != w.up {
					visible, other = true, true
				}
				if p.notes && kind == honest && p.at.After(w.since) && !slices.ContainsFunc(restarts, func(at time.Time) bool { return at.After(w.since) && at.Before(p.at) }) {
					visible = true
				}
			}
			// After a long time without a reading, it's never said to have been like that since before, unless the switch
			// could tell. Then nobody knows of a change before it either.
			forgotten := false
			for j, p := range polls {
				if j == 0 || p.at.Sub(polls[j-1].at) <= longGone {
					continue
				}
				if w.since.After(polls[j-1].at) && !w.since.After(p.at) && (kind != stuck || s.LastChange == nil) && w.since.After(s.Since.By.Add(slack+time.Second)) {
					fail("nobody was looking when it changed")
				}
				forgotten = forgotten || !w.since.After(polls[j-1].at)
			}
			if len(w.all) == 0 || w.since.Before(polls[0].at) {
				visible = kind != stuck || liar // there's nothing to miss
			}
			const close = slack + time.Second
			// Whatever the switch says, and however long nobody looked.
			for _, p := range polls {
				if p.up[i] != w.up && p.at.After(s.Since.By.Add(close)) {
					fail(fmt.Sprintf("somebody has seen it otherwise at %v", p.at))
				}
			}
			switch {
			case !visible:
			case kind == stuck && s.LastChange != nil: // a lie that nobody could see through
			case w.since.After(s.Since.By.Add(close)):
				fail("it has changed since")
			case !s.Since.After.IsZero() && w.since.Before(s.Since.After.Add(-close)):
				fail("it hasn't changed since")
			case other && s.Since.After.IsZero() && !forgotten:
				fail("nobody remembers when it changed")
			}
			if !s.Since.After.IsZero() && s.Since.By.Sub(s.Since.After) < 10*time.Second {
				exact++
			}
		}
		if t.Failed() {
			return exact, liar
		}
	}
	return exact, liar
}
