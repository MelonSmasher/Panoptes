package porthealth

import (
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

var (
	noon   = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	booted = noon.Add(-1000 * time.Hour)
)

func ptr[T any](v T) *T { return &v }

// What's counted from one reading to the next, or that nothing is.
func TestErrorsBetweenTwoReadings(t *testing.T) {
	t.Parallel()
	const top = math.MaxUint32
	for name, test := range map[string]struct {
		was, is    Counters
		after      time.Duration // an hour if it's zero
		isUp       time.Time     // booted if it's zero
		says       bool          // whether the switch says when it started
		n, damaged uint64
	}{
		"some":                          {was: Counters{In: 5, Out: 7}, is: Counters{In: 25, Out: 8}, says: true, n: 21},
		"none":                          {was: Counters{In: 5, Out: 7}, is: Counters{In: 5, Out: 7}, says: true},
		"damaged ones among them":       {was: Counters{In: 5, Damaged: ptr[uint32](4)}, is: Counters{In: 25, Damaged: ptr[uint32](20)}, says: true, n: 20, damaged: 16},
		"damaged ones besides":          {was: Counters{Damaged: ptr[uint32](4)}, is: Counters{Out: 1, Damaged: ptr[uint32](20)}, says: true, n: 17, damaged: 16},
		"it says so only now":           {was: Counters{In: 5}, is: Counters{In: 6, Damaged: ptr[uint32](900)}, says: true, n: 1},
		"a restart":                     {was: Counters{In: 5}, is: Counters{In: 900}, isUp: noon.Add(30 * time.Minute), says: true},
		"somebody has cleared them":     {was: Counters{In: 500, Out: 5}, is: Counters{In: 3, Out: 90}, says: true},
		"only one was cleared":          {was: Counters{In: 500, Damaged: ptr[uint32](400)}, is: Counters{In: 900, Damaged: ptr[uint32](1)}, says: true},
		"the module was put in again":   {was: Counters{In: 5, Reset: ptr[uint32](0)}, is: Counters{In: 900, Reset: ptr[uint32](77)}, says: true},
		"the same time of the last one": {was: Counters{In: 5, Reset: ptr[uint32](77)}, is: Counters{In: 9, Reset: ptr[uint32](77)}, says: true, n: 4},
		"around the end":                {was: Counters{In: top - 9}, is: Counters{In: 10}, says: true, n: 20},
		"around the end, but nobody knows if it ran through": {was: Counters{In: top - 9}, is: Counters{In: 10}},
		"from far below the end":                             {was: Counters{In: top / 2}, is: Counters{In: 10}, says: true},
		"it never says when it started":                      {was: Counters{In: 5}, is: Counters{In: 9}, n: 4},
		"after two days":                                     {was: Counters{In: 5}, is: Counters{In: 900}, says: true, after: 48 * time.Hour},
		"after a day":                                        {was: Counters{In: 5}, is: Counters{In: 900}, says: true, after: 25 * time.Hour, n: 895},
		"its clock is off a little":                          {was: Counters{In: 5}, is: Counters{In: 9}, says: true, isUp: booted.Add(20 * time.Second), n: 4},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			up := func(at time.Time) time.Time {
				if !test.says {
					return time.Time{}
				}
				if at.IsZero() {
					return booted
				}
				return at
			}
			first := Reading{At: noon, Started: up(time.Time{}), Errors: []Errors{{"1", test.was}}}
			out := first.Take(Known{})
			if len(out.Days) > 0 || len(out.Ports) != 1 {
				t.Fatalf("the first reading: %+v", out)
			}
			after := test.after
			if after == 0 {
				after = time.Hour
			}
			second := Reading{At: noon.Add(after), Started: up(test.isUp), Errors: []Errors{{"1", test.is}}}
			out = second.Take(Known{Ports: map[string]PortState{"1": out.Ports[0]}})
			var n, damaged uint64
			for _, d := range out.Days {
				n, damaged = n+d.Errors, damaged+d.Damaged
				if want := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC).Add(after.Truncate(24 * time.Hour)); d.Port != "1" || !d.Day.Equal(want) {
					t.Errorf("it's for port %s on %v, want %v", d.Port, d.Day, want)
				}
			}
			if n != test.n || damaged != test.damaged {
				t.Errorf("%d errors, %d of them damaged, want %d and %d", n, damaged, test.n, test.damaged)
			}
			// Whatever happened, the next one goes on from here.
			if got := out.Ports[0]; got.In != test.is.In || !got.At.Equal(second.At) || !got.Started.Equal(second.Started) {
				t.Errorf("what's kept is %+v", got)
			}
		})
	}
}

// Who is told about a port, and when. Each letter is a reading, an hour after the one before: '.' has no errors, 'f' four, 'm' 150,
// 'M' 9,000, 'R' comes after a restart, and '-' is an hour without a reading. '!' comes after a reading that somebody is told of.
func TestWhenSomebodyIsToldOfErrors(t *testing.T) {
	t.Parallel()
	week := strings.Repeat(".", 7*24+1) // the first one is only what the others are compared with
	for name, test := range map[string]string{
		"a sound port that goes bad":        week + "mmm!mmmm",
		"for two hours":                     week + "mm..mm..",
		"after a few days":                  strings.Repeat(".", 100) + "mmmmmmmmmm",
		"always bad":                        strings.Repeat("m", 10*24),
		"a few now and then":                strings.Repeat("."+strings.Repeat(".", 90)+"f", 2) + "mmm!m",
		"some every day":                    strings.Repeat(strings.Repeat(".", 23)+"f", 9) + "mmmmm",
		"again the next day":                week + "mmm!m" + strings.Repeat(".", 24) + "mmmmm",
		"again after a week":                week + "mmm!m" + week + "mmm!m",
		"a restart in between":              week + "mRmm!mm",
		"a few hours without a reading":     week + "m-----Mm!m",
		"an outage while it goes on":        week + "mmm!m" + strings.Repeat("-", 40) + "Mmmmmm",
		"an outage before anybody was told": week + "mm" + strings.Repeat("-", 40) + "Mmmm!m",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			known, now, up := Known{Ports: map[string]PortState{}}, noon, booted
			var in uint32
			got := ""
			for _, c := range strings.ReplaceAll(test, "!", "") {
				now = now.Add(time.Hour)
				got += string(c)
				switch c {
				case '-':
					continue
				case 'f':
					in += 4
				case 'm':
					in += 150
				case 'M':
					in += 9_000
				case 'R':
					in, up = 20, now.Add(-time.Minute)
				}
				r := Reading{At: now, Started: up, Errors: []Errors{{"1", Counters{In: in}}}}
				out := r.Take(known)
				if len(out.Bad) > 0 {
					got += "!"
				}
				known.Ports["1"] = out.Ports[0]
			}
			if got != test {
				t.Errorf("somebody is told at\n%s, want\n%s", got, test)
			}
		})
	}
}

// An eye that has started again asks at once, and that's no hour.
func TestReadingsThatComeSoon(t *testing.T) {
	t.Parallel()
	known, now := Known{Ports: map[string]PortState{}, Power: map[string]PowerState{}, Units: map[uint32]UnitState{}}, noon
	var in, denied uint32
	told, days := "", uint64(0)
	read := func(after time.Duration) {
		now = now.Add(after)
		r := Reading{At: now, Started: booted, Errors: []Errors{{"1", Counters{In: in}}}, Power: []Power{{Port: "1", Denied: ptr(denied)}}, Units: []Unit{{1, 95, 100}}}
		out := r.Take(known)
		known.Ports["1"], known.Power["1"], known.Units[1] = out.Ports[0], out.Power[0], out.Units[0]
		for _, d := range out.Days {
			days += d.Errors
		}
		told += strings.Repeat("e", len(out.Bad)) + strings.Repeat("r", len(out.Refused)) + strings.Repeat("s", len(out.Short))
	}
	for range 8 * 24 {
		read(time.Hour)
	}
	if told != "s" {
		t.Fatalf("somebody was told %q of a unit that's short, and nothing else", told)
	}
	for range 11 {
		in, denied = in+300, denied+1
		read(5 * time.Minute)
	}
	if told != "s" {
		t.Errorf("after 55 minutes with 11 readings, somebody was told %q", told)
	}
	for range 25 {
		in, denied = in+300, denied+1
		read(5 * time.Minute)
	}
	if told != "sre" {
		t.Errorf("after three hours, somebody was told %q", told)
	}
	if days != 36*300 {
		t.Errorf("%d errors were counted", days)
	}
}

// A port that refuses somebody power: '+' is a reading where it has once more, '.' one where it hasn't, 'g' one where it gives power,
// and 'R' one after a restart.
func TestWhenSomebodyIsToldOfRefusedPower(t *testing.T) {
	t.Parallel()
	for _, test := range []string{
		"..++!+++", "+.+.+.+", "..++!..++", "..++!" + strings.Repeat(".", 7*24) + "++!", "+R+", "+R++!", "+g+", "ggg",
	} {
		known, now, up := Known{Power: map[string]PowerState{}}, noon, booted
		denied := uint32(9)
		// The first one is only what the others are compared with.
		got := ""
		for i, c := range "." + strings.ReplaceAll(test, "!", "") {
			now = now.Add(time.Hour)
			switch c {
			case '+':
				denied++
			case 'R':
				denied, up = 3, now.Add(-time.Minute)
			}
			r := Reading{At: now, Started: up, Power: []Power{{Port: "1", Giving: c == 'g', Denied: ptr(denied)}}}
			out := r.Take(known)
			known.Power["1"] = out.Power[0]
			if i == 0 {
				continue
			}
			if got += string(c); len(out.Refused) > 0 {
				got += "!"
			}
		}
		if got != test {
			t.Errorf("somebody is told at %s, want %s", got, test)
		}
	}
}

// How much of what it has a unit gives, in percent, and after which somebody is told.
func TestWhenSomebodyIsToldOfAUnit(t *testing.T) {
	t.Parallel()
	for _, test := range []string{
		"50 90 91! 95 99", "89 89 89", "90 50 90 50", "90 90! 85 90 90", "90 90! 79 90 90!", "105 110!", "111 111 2000", "90 90! 200 90 90!",
	} {
		known, now := Known{Units: map[uint32]UnitState{}}, noon
		var got []string
		for _, s := range strings.Fields(test) {
			now = now.Add(time.Hour)
			var percent uint32
			if _, err := fmt.Sscanf(s, "%d", &percent); err != nil {
				t.Fatal(err)
			}
			r := Reading{At: now, Units: []Unit{{1, percent, 100}}}
			out := r.Take(known)
			known.Units[1] = out.Units[0]
			text := fmt.Sprint(percent)
			if len(out.Short) > 0 {
				text += "!"
			}
			got = append(got, text)
		}
		if got := strings.Join(got, " "); got != test {
			t.Errorf("somebody is told at %s, want %s", got, test)
		}
	}
	if (Unit{Number: 1}).Believable() {
		t.Error("a unit without any power is believed")
	}
}

// Nobody knows how many errors a port has before two readings have been compared, and it's the same again after a long time without one.
func TestSinceWhenErrorsAreCounted(t *testing.T) {
	t.Parallel()
	known := Known{Ports: map[string]PortState{}}
	at := func(hours int) time.Time { return noon.Add(time.Duration(hours) * time.Hour) }
	for _, step := range []struct {
		hour   int
		starts bool
		want   time.Time
	}{{0, false, time.Time{}}, {1, true, time.Time{}}, {2, false, at(1)}, {3, false, at(1)}, {4, true, at(1)}, {50, false, time.Time{}}, {51, false, at(50)}} {
		started := booted
		if step.starts || step.hour > 0 {
			started = at(0).Add(30 * time.Minute)
		}
		if step.hour > 3 {
			started = at(3).Add(30 * time.Minute)
		}
		r := Reading{At: at(step.hour), Started: started, Errors: []Errors{{"1", Counters{In: uint32(step.hour)}}}}
		known.Ports["1"] = r.Take(known).Ports[0]
		if got := known.Ports["1"].Counted; !got.Equal(step.want) {
			t.Errorf("after %d hours, they've been counted since %v, want %v", step.hour, got, step.want)
		}
	}
}
