package connected

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 3, 2, 8, 0, 0, 0, time.UTC)

// at is a time in the story, in minutes.
func at(minutes float64) time.Time { return start.Add(time.Duration(minutes * float64(time.Minute))) }

const hour = 60.0

// stay is when a device was on a port, in minutes.
type stay struct {
	on, site string
	from, to float64
	behind   bool // it was only somewhere behind the port
}

// story is what the switches were asked, and what there was to see.
type story struct {
	stays []stay
	// closed are the times when nobody read any switch.
	closed [][2]float64
	links  map[string]link
	signs  []float64
	now    float64
	// from is the first reading that's still known.
	from float64
	// every is how often the switches are read, if it isn't every 5 minutes.
	every float64
}

// known makes runs of it as ingest does. The name of each switch is that of the port.
func (s story) known() known {
	every := cmp.Or(s.every, 5)
	k := known{MAC: "mac", Unread: map[table][]span{}, Links: map[place]link{}}
	var polls []float64
	var times []time.Time
	for m := s.from; m <= s.now; m += every {
		if !slices.ContainsFunc(s.closed, func(c [2]float64) bool { return m > c[0] && m < c[1] }) {
			polls, times = append(polls, m), append(times, at(m))
		}
	}
	gaps := unreadIn(times, time.Duration(every)*time.Minute)
	ports := map[string][]stay{}
	for _, x := range s.stays {
		ports[x.on] = append(ports[x.on], x)
	}
	for on, stays := range ports {
		t := table{Switch: on}
		k.Unread[t] = gaps
		var r *run
		for i, m := range polls {
			j := slices.IndexFunc(stays, func(x stay) bool { return m >= x.from && m <= x.to })
			if j < 0 {
				if r != nil {
					r.After = at(m)
					k.Runs, r = append(k.Runs, *r), nil
				}
				continue
			}
			if r == nil {
				r = &run{Table: t, Place: place{on, "1"}, Site: stays[j].site, Exact: !stays[j].behind, First: at(m), Oldest: at(polls[0]), Newest: at(polls[len(polls)-1]), Every: time.Duration(every) * time.Minute}
				if i > 0 {
					r.Before = at(polls[i-1])
				}
			}
			r.Last = at(m)
		}
		if r != nil {
			r.There = true
			k.Runs = append(k.Runs, *r)
		}
	}
	for on, l := range s.links {
		k.Links[place{on, "1"}] = l
	}
	for _, m := range s.signs {
		k.SignIns = append(k.SignIns, at(m))
	}
	return k
}

// said puts times into words: minutes, with < for "or earlier" and > for "or later". Behind a slash is until when it was plugged in, if that's
// longer than it was heard.
func said(list []Time) string {
	var out []string
	minute := func(t time.Time) string { return fmt.Sprint(t.Sub(start).Minutes()) }
	for _, t := range list {
		s := minute(t.From) + " to "
		if t.Earlier {
			s = "<" + s
		}
		switch {
		case t.Here:
			s += "still"
		case t.open():
			s += minute(t.Heard) + "/still"
		case t.Until.Equal(t.Heard):
			s += minute(t.Heard)
		default:
			s += minute(t.Heard) + "/" + minute(t.Until)
		}
		if t.Later {
			s += ">"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestTimes(t *testing.T) {
	t.Parallel()
	const day = 24 * hour
	alone := func(now float64, lost ...span) map[string]link {
		return map[string]link{"desk": {Up: true, Read: at(now), Lost: lost, On: []onPort{{MAC: "mac", First: at(60), Last: at(540)}}}}
	}
	with := func(now float64, others ...onPort) map[string]link {
		return map[string]link{"desk": {Up: true, Read: at(now), On: others}}
	}
	lostAt := func(m float64) span { return span{at(m), at(m)} }
	for name, c := range map[string]struct {
		story
		want string
	}{
		"a day at work":                     {story{stays: []stay{{"ap", "hq", 60, 540, true}}, now: 700}, "60 to 540"},
		"still here":                        {story{stays: []stay{{"ap", "hq", 60, 900, true}}, now: 700}, "60 to still"},
		"it was there when it all began":    {story{stays: []stay{{"ap", "hq", 0, 100, true}}, now: 700}, "<0 to 100"},
		"a night away, and the same port":   {story{stays: []stay{{"ap", "hq", 60, 540, true}, {"ap", "hq", 1500, 1700, true}}, now: 2000}, "60 to 540, 1500 to 1700"},
		"silent for a moment":               {story{stays: []stay{{"ap", "hq", 60, 100, true}, {"ap", "hq", 145, 300, true}}, now: 700}, "60 to 300"},
		"away for longer":                   {story{stays: []stay{{"ap", "hq", 60, 100, true}, {"ap", "hq", 150, 300, true}}, now: 700}, "60 to 100, 150 to 300"},
		"nobody has seen it for 15 minutes": {story{stays: []stay{{"ap", "hq", 60, 200, true}}, now: 215}, "60 to still"},
		"and for 20":                        {story{stays: []stay{{"ap", "hq", 60, 200, true}}, now: 220}, "60 to 200"},
		"past ten access points": {story{stays: func() (out []stay) {
			for i := range 10 {
				out = append(out, stay{fmt.Sprintf("ap%d", i), "hq", 60 + 20*float64(i), 75 + 20*float64(i), true})
			}
			return out
		}(), now: 700}, "60 to 255"},
		"to another site": {story{stays: []stay{{"ap", "hq", 60, 100, true}, {"far", "annex", 120, 300, true}}, now: 700}, "60 to 100, 120 to 300"},

		"the sign-in came first":            {story{stays: []stay{{"ap", "hq", 60, 540, true}}, signs: []float64{57, 58, 300}, now: 700}, "57 to 540"},
		"before the reading without it":     {story{stays: []stay{{"ap", "hq", 60, 540, true}}, signs: []float64{54}, now: 700}, "60 to 540"},
		"a sign-in after the first reading": {story{stays: []stay{{"ap", "hq", 60, 540, true}}, signs: []float64{61}, now: 700}, "60 to 540"},

		"an hour without readings":                  {story{stays: []stay{{"ap", "hq", 60, 540, true}}, closed: [][2]float64{{200, 260}}, now: 700}, "60 to 540"},
		"and silent in the first one after":         {story{stays: []stay{{"ap", "hq", 60, 200, true}, {"ap", "hq", 265, 540, true}}, closed: [][2]float64{{200, 260}}, now: 700}, "60 to 540"},
		"a night without readings":                  {story{stays: []stay{{"ap", "hq", 60, 1000, true}}, closed: [][2]float64{{200, 800}}, now: 1100}, "60 to 200>, <800 to 1000"},
		"it left while nobody read":                 {story{stays: []stay{{"ap", "hq", 60, 220, true}}, closed: [][2]float64{{200, 260}}, now: 700}, "60 to 200>"},
		"it came while nobody read":                 {story{stays: []stay{{"ap", "hq", 230, 540, true}}, closed: [][2]float64{{200, 260}}, now: 700}, "<260 to 540"},
		"nobody has read the switch for 25 minutes": {story{stays: []stay{{"ap", "hq", 60, 900, true}}, closed: [][2]float64{{200, 900}}, now: 225}, "60 to still"},
		"and for 35":                                {story{stays: []stay{{"ap", "hq", 60, 900, true}}, closed: [][2]float64{{200, 900}}, now: 235}, "60 to 200>"},

		"a computer sleeps for the night":       {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, links: alone(1700), now: 1700}, "60 to 540/1500, 1500 to still"},
		"it sleeps now":                         {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: alone(1200), now: 1200}, "60 to 540/still"},
		"for longer than a day":                 {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: alone(540 + day + 5), now: 540 + day + 5}, "60 to 540"},
		"it sleeps, and somebody unplugs it":    {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: alone(2800, lostAt(800)), now: 2800}, "60 to 540/800"},
		"the link was lost when it left":        {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, links: alone(1700, lostAt(542), lostAt(1499)), now: 1700}, "60 to 540/542, 1500 to still"},
		"between two readings of the link":      {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, links: alone(1700, span{at(535), at(550)}), now: 1700}, "60 to 540, 1500 to still"},
		"the link came up when it was plugged":  {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: alone(1200, lostAt(58)), now: 1200}, "60 to 540/still"},
		"behind a phone":                        {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, links: with(1700, onPort{"phone", at(0), time.Time{}}), now: 1700}, "60 to 540, 1500 to still"},
		"somebody else had the port until then": {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: with(1200, onPort{"other", at(0), at(50)}), now: 1200}, "60 to 540/still"},
		"somebody else has it the next morning": {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: with(1700, onPort{"other", at(1300), time.Time{}}), now: 1700}, "60 to 540/1300"},
		"somewhere behind the port":             {story{stays: []stay{{"desk", "hq", 60, 540, true}, {"desk", "hq", 1500, 1700, true}}, links: alone(1700), now: 1700}, "60 to 540, 1500 to still"},
		"nobody knows anything about the link":  {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, now: 1700}, "60 to 540, 1500 to still"},
		"it sleeps, and nobody reads the port":  {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: alone(600), now: 1200}, "60 to 540/600>"},
		"the port isn't up":                     {story{stays: []stay{{"desk", "hq", 60, 540, false}}, links: map[string]link{"desk": {Read: at(1200)}}, now: 1200}, "60 to 540"},
		"it sleeps, and turns up elsewhere":     {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"ap", "hq", 800, 900, true}}, links: alone(1000), now: 1000}, "60 to 540, 800 to 900"},
		"unplugged, and then elsewhere":         {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"ap", "hq", 800, 900, true}}, links: alone(1000, lostAt(600)), now: 1000}, "60 to 540/600, 800 to 900"},
		"read every hour, and a night away":     {story{stays: []stay{{"ap", "hq", 60, 540, true}, {"ap", "hq", 1500, 1700, true}}, every: 60, now: 1700}, "60 to 540, 1500 to still"},
		"read every quarter of an hour":         {story{stays: []stay{{"ap", "hq", 60, 540, true}, {"ap", "hq", 570, 700, true}, {"ap", "hq", 900, 1000, true}}, every: 15, now: 1200}, "60 to 690, 900 to 990"},
		"read every hour, and once not at all":  {story{stays: []stay{{"ap", "hq", 60, 540, true}}, every: 60, closed: [][2]float64{{200, 260}}, now: 700}, "60 to 540"},
		"a sign-in after a night plugged in":    {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, signs: []float64{1497}, links: alone(1700), now: 1700}, "60 to 540/1497, 1497 to still"},

		"two sites have it at once, from the same moment": {story{stays: []stay{{"ap", "hq", 60, 120, true}, {"far", "annex", 60, 300, true}}, now: 700}, "60 to 300"},
		"two sites, one within the other":                 {story{stays: []stay{{"ap", "hq", 60, 900, true}, {"far", "annex", 120, 180, true}}, now: 700}, "60 to still"},
	} {
		if got := said(c.known().times(at(c.now))); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// Of two pieces that end with the same reading, the one that's still there counts, whichever comes first.
func TestTheOneThatIsThereCounts(t *testing.T) {
	t.Parallel()
	k := story{stays: []stay{{"ap", "hq", 60, 700, true}, {"far", "hq", 60, 700, true}}, now: 700}.known()
	for i := range k.Runs {
		for j := range k.Runs {
			k.Runs[j].There = i == j
			if i != j {
				k.Runs[j].After = at(740) // that one wasn't read for a while after it
			} else {
				k.Runs[j].After = time.Time{}
			}
		}
		if got := said(k.times(at(700))); got != "60 to still" {
			t.Errorf("if number %d is there: %s", i, got)
		}
	}
}

// A run that's still going on is kept from its beginning, months ago, and the readings only for two days.
func TestTheFirstHour(t *testing.T) {
	t.Parallel()
	k := story{stays: []stay{{"ap", "hq", 0, 700, true}}, now: 700}.known()
	k.Runs[0].First = at(-100 * 24 * hour)
	now := k.times(at(700))
	if got := said(now); got != "<0 to still" {
		t.Errorf("without anything that's written down: %s", got)
	}
	k.Written = []Time{{MAC: "mac", From: at(-3000), Heard: at(640)}}
	if got := said(k.times(at(700))); got != "-3000 to still" {
		t.Errorf("with its beginning written down: %s", got)
	}
}

// Whatever is written down once an hour from the last two days has to be the same as if everything was still known. A day after the end of a
// story, nothing changes any more.
func TestTimesAreTheSameHourByHour(t *testing.T) {
	t.Parallel()
	const day = 24 * hour
	stories := map[string]story{
		"every day at work": {stays: func() (out []stay) {
			for d := range 5 {
				out = append(out, stay{"ap", "hq", float64(d)*day + 60, float64(d)*day + 540, true}, stay{"ap2", "hq", float64(d)*day + 560, float64(d)*day + 600, true})
			}
			return out
		}()},
		"a printer that's quiet now and then": {stays: func() (out []stay) {
			for m := 60.0; m < 5*day; m += 100 {
				out = append(out, stay{"desk", "hq", m, m + 70, false})
			}
			return out
		}()},
		"every night in its dock": {stays: func() (out []stay) {
			for d := range 5 {
				out = append(out, stay{"desk", "hq", float64(d)*day + 60, float64(d)*day + 540, false})
			}
			return out
		}(), links: map[string]link{"desk": {Up: true, Lost: []span{{at(2*day + 700), at(2*day + 700)}}}}},
		"two sites":                  {stays: []stay{{"ap", "hq", 60, 500, true}, {"far", "annex", 520, 900, true}, {"ap", "hq", 930, 1300, true}}},
		"two sites at once":          {stays: []stay{{"ap", "hq", 0, 5 * day, true}, {"far", "annex", 60, 120, true}, {"far", "annex", 3000, 3100, true}}},
		"two sites from the first":   {stays: []stay{{"ap", "hq", 60, 120, true}, {"far", "annex", 60, 300, true}}},
		"a weekend without readings": {stays: []stay{{"ap", "hq", 60, 6000, true}}, closed: [][2]float64{{1000, 1000 + 2.5*day}}},
		"and on another switch then": {stays: []stay{{"ap", "hq", 60, 6000, true}, {"ap2", "hq", 60, 300, true}}, closed: [][2]float64{{1000, 1000 + 2.5*day}}},
		"a sign-in":                  {stays: []stay{{"ap", "hq", 60, 500, true}}, signs: []float64{57}},
		"gone for a day":             {stays: []stay{{"ap", "hq", 60, 500, true}, {"ap", "hq", 500 + day, 900 + day, true}}},
	}
	for name, s := range stories {
		const end = 7 * day
		upTo := func(now float64) known {
			part := s
			part.now, part.links = now, map[string]link{}
			for on, l := range s.links {
				l.Read = at(now)
				l.Lost = slices.DeleteFunc(slices.Clone(l.Lost), func(x span) bool { return x.By.After(at(now)) })
				part.links[on] = l
			}
			return part.known()
		}
		want := said(upTo(end).times(at(end)))
		var stored []Time
		for now := hour; now <= end; now += hour {
			// Runs stay for two days after they have ended, and so do readings.
			k := upTo(now)
			since := at(now).Add(-tablesKept)
			k.Runs = slices.DeleteFunc(k.Runs, func(r run) bool { return r.Last.Before(since) })
			for i := range k.Runs {
				r := &k.Runs[i]
				if r.Before.Before(since) {
					r.Before = time.Time{}
				}
				if r.Oldest.Before(since) {
					r.Oldest = r.Newest
					for m := s.from; m <= now; m += 5 {
						if !at(m).Before(since) && !slices.ContainsFunc(s.closed, func(c [2]float64) bool { return m > c[0] && m < c[1] }) {
							r.Oldest = at(m)
							break
						}
					}
				}
			}
			for t := range k.Unread {
				k.Unread[t] = slices.DeleteFunc(slices.Clone(k.Unread[t]), func(s span) bool { return s.After.Before(since) })
			}
			if now > 4*hour && now < 10*hour {
				k.SignIns = nil // the last one of a day takes the place of others
			}
			round := func() {
				i, _ := slices.BinarySearchFunc(stored, k.since(at(now)), byFrom)
				i = max(i-1, 0)
				k.Written = stored[i:]
				stored = append(slices.Clone(stored[:i]), k.times(at(now))...)
			}
			round()
			before := said(stored)
			if round(); said(stored) != before {
				t.Fatalf("%s: a second time at %v changes %s to %s", name, now/hour, before, said(stored))
			}
			if !sound(stored) {
				t.Fatalf("%s: at %v, times overlap: %s", name, now/hour, said(stored))
			}
		}
		if got := said(stored); got != want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
}

// What's written down goes on in whatever overlaps it, and stays as it is otherwise.
func TestWhatIsWrittenDown(t *testing.T) {
	t.Parallel()
	x := func(from, heard, until float64) Time {
		return Time{MAC: "mac", From: at(from), Heard: at(heard), Until: at(until)}
	}
	open := func(from, heard float64) Time { return Time{MAC: "mac", From: at(from), Heard: at(heard)} }
	desk := func(now float64) map[string]link { return map[string]link{"desk": {Up: true, Read: at(now)}} }
	for name, c := range map[string]struct {
		story
		written []Time
		want    string
	}{
		"nothing is left of it":               {story{now: 700}, []Time{x(-900, -800, -700)}, "-900 to -800/-700"},
		"it wasn't over, and nothing is left": {story{now: 700}, []Time{open(-900, 640)}, "-900 to 640>"},
		"it goes on":                          {story{stays: []stay{{"ap", "hq", 0, 700, true}}, now: 700}, []Time{open(-900, 640)}, "-900 to still"},
		"it has left since":                   {story{stays: []stay{{"ap", "hq", 0, 650, true}}, now: 700}, []Time{open(-900, 640)}, "-900 to 650"},
		"it's back after that":                {story{stays: []stay{{"ap", "hq", 660, 700, true}}, now: 700}, []Time{open(-900, 500)}, "-900 to 500>, 660 to still"},
		"it's back within 45 minutes, nobody knows where it was": {story{stays: []stay{{"far", "annex", 20, 700, true}}, now: 700}, []Time{x(-900, -5, -5)}, "-900 to -5, 20 to still"},
		"a late reading says that it came earlier":               {story{stays: []stay{{"ap", "hq", 60, 300, true}}, now: 700}, []Time{x(100, 300, 300)}, "60 to 300"},
		"a late one joins two":                                   {story{stays: []stay{{"ap", "hq", 60, 300, true}}, now: 700}, []Time{x(60, 100, 100), x(200, 300, 300)}, "60 to 300"},
		"a sign-in that's replaced by a later one":               {story{stays: []stay{{"ap", "hq", 60, 700, true}}, now: 700}, []Time{open(57, 640)}, "57 to still"},
		"a sign-in that comes late":                              {story{stays: []stay{{"ap", "hq", 60, 700, true}}, signs: []float64{57}, now: 700}, []Time{open(60, 640)}, "57 to still"},
		"and shortens what was plugged in before":                {story{stays: []stay{{"desk", "hq", 60, 540, false}, {"desk", "hq", 1500, 1700, false}}, signs: []float64{1497}, links: desk(1700), now: 1700}, []Time{x(60, 540, 1500), open(1500, 1640)}, "60 to 540/1497, 1497 to still"},
		"also if that has left the readings":                     {story{stays: []stay{{"desk", "hq", 1500, 1700, false}}, signs: []float64{1497}, links: desk(1700), now: 1700, from: 1400}, []Time{x(60, 540, 1500), open(1500, 1640)}, "60 to 540/1497, 1497 to still"},
		"the beginning isn't in the readings any more":           {story{stays: []stay{{"ap", "hq", 0, 300, true}}, now: 700}, []Time{x(-900, 300, 300)}, "-900 to 300"},
		"or only just": {story{stays: []stay{{"ap", "hq", 0, 300, true}}, now: 700}, []Time{x(0, 300, 300)}, "0 to 300"},
		"its switch is deleted, and it's on another one": {story{stays: []stay{{"far", "annex", 650, 700, true}}, now: 700}, []Time{open(-900, 640)}, "-900 to 640>, 650 to still"},
	} {
		k := c.known()
		k.Written = c.written
		got := k.times(at(c.now))
		if said(got) != c.want || !sound(got) {
			t.Errorf("%s: %s, want %s", name, said(got), c.want)
		}
	}
}

// A run can be left although the readings that it's from are deleted already. It says nothing any more.
func TestARunWithoutItsReadings(t *testing.T) {
	t.Parallel()
	k := story{stays: []stay{{"ap", "hq", 60, 300, true}}, now: 700}.known()
	k.Runs[0].Oldest = at(400)
	if got := k.times(at(700)); len(got) > 0 {
		t.Errorf("it says %s", said(got))
	}
}

// A time that began with a sign-in can turn out to have begun with an earlier one. Then the one before that is over sooner, so it has to be looked at
// as well.
func TestASignInThatCutsTheTimeBefore(t *testing.T) {
	t.Parallel()
	stored := []Time{{MAC: "mac", From: at(60), Heard: at(540), Until: at(1497)}, {MAC: "mac", From: at(1497), Heard: at(1640)}}
	k := story{stays: []stay{{"desk", "hq", 1500, 1700, false}}, signs: []float64{1492, 1497}, now: 1700, from: 1491}.known()
	for i := range k.Runs {
		k.Runs[i].Before = at(1491) // the readings are from every 5 minutes, and this is the last one without the device
	}
	i, _ := slices.BinarySearchFunc(stored, k.since(at(1700)), byFrom)
	k.Written = stored[max(i-1, 0):]
	if got := said(k.times(at(1700))); got != "60 to 540/1492, 1492 to still" {
		t.Errorf("%s", got)
	}
}
