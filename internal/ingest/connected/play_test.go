package connected

import (
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// days is a made-up week of one device, in minutes, and of the switches that see it.
type days struct {
	seed uint64
	// heard is when each switch would have the device in its table.
	heard map[string][][2]float64
	// polls are the readings of each switch, with when ingest gets them.
	polls map[string][]delivery
	// deleted is when a switch is deleted.
	deleted map[string]float64
	// lost is when the link of the desk's port was lost, and others are other devices on it.
	lost   []float64
	others []onPort
	// signs are the sign-ins, with when they're known.
	signs []delivery
	// off is when ingest doesn't run.
	off [2]float64
	end float64
}

// delivery is something that ingest gets later than it was. There says of a reading that it had the device.
type delivery struct {
	at, by float64
	there  bool
}

// The desk is a port of its own. Everything else is only somewhere behind a port.
var switches = map[string]string{"desk": "hq", "floor": "hq", "stairs": "hq", "far": "annex"}

const playedDays = 8 * 24 * hour

func newDays(seed uint64) *days {
	r := rand.New(rand.NewPCG(seed, 7))
	d := &days{seed: seed, heard: map[string][][2]float64{}, polls: map[string][]delivery{}, deleted: map[string]float64{}, end: playedDays}
	names := []string{"desk", "floor", "stairs", "far"}
	chance := func(n float64) bool { return r.Float64() < n }
	between := func(a, b float64) float64 { return a + float64(r.IntN(int(b-a)+1)) }

	if chance(0.3) {
		from := between(0, playedDays-10*hour)
		d.off = [2]float64{from, from + []float64{between(20, 5*hour), between(hour, 72*hour)}[r.IntN(2)]}
	}
	// The device stays somewhere, is silent for a moment, walks on, or goes away for longer.
	last := ""
	for at := between(0, 600); at < playedDays; {
		name := names[r.IntN(len(names))]
		if last != "" && chance(0.4) {
			name = last
		}
		stay := []float64{between(1, 30), between(30, 10*hour), between(5*hour, 60*hour)}[r.IntN(3)]
		if chance(0.3) {
			d.signs = append(d.signs, delivery{at: at - between(1, 12), by: at + []float64{0, between(0, 20*hour)}[r.IntN(2)]})
		}
		if last == "desk" && chance(0.5) {
			d.lost = append(d.lost, at-1)
		}
		for left := at; left < at+stay; {
			part := min(between(10, 8*hour), at+stay-left)
			d.heard[name] = append(d.heard[name], [2]float64{left, left + part})
			left += part + between(6, 44)
		}
		if chance(0.05) { // another device with its address, or a table that's old
			other := names[r.IntN(len(names))]
			from := at + between(0, stay)
			d.heard[other] = append(d.heard[other], [2]float64{from, from + between(5, 300)})
		}
		at += stay + []float64{between(0, 20), between(20, 90), between(90, 20*hour)}[r.IntN(3)]
		if name == "desk" && chance(0.4) {
			d.lost = append(d.lost, at-between(0, 20))
		}
		if name == "desk" && chance(0.1) {
			from := at + between(0, 300)
			d.others = append(d.others, onPort{"other", start.Add(time.Duration(from) * time.Minute), start.Add(time.Duration(from+100) * time.Minute)})
		}
		last = name
	}
	// Somebody deletes a switch just before the hour, and its device is somewhere else within minutes.
	for range r.IntN(3) - 1 {
		name := names[r.IntN(len(names))]
		if len(d.heard[name]) == 0 {
			continue
		}
		stay := d.heard[name][r.IntN(len(d.heard[name]))]
		gone := math.Ceil(stay[0]/60+1)*60 - between(0, 4)
		d.deleted[name] = gone
		_ = between(0, 8) // so that a seed stays the week that it was
		if other := names[r.IntN(len(names))]; other != name && chance(0.7) {
			d.heard[other] = append(d.heard[other], [2]float64{gone - 5, gone + between(30, 600)})
		}
	}
	for i, name := range names {
		var unread, late [][2]float64
		for range r.IntN(3) {
			from := between(0, playedDays)
			unread = append(unread, [2]float64{from, from + []float64{between(20, 5*hour), between(20, 60*hour)}[r.IntN(2)]})
		}
		if chance(0.3) {
			from := between(0, playedDays)
			late = append(late, [2]float64{from, from + between(20, 30*hour)})
		}
		// A switch can be new, too.
		first := 0.0
		if chance(0.2) {
			first = between(0, 4*24*hour)
		}
		in := func(list [][2]float64, at float64) (until float64, is bool) {
			for _, x := range list {
				if at > x[0] && at < x[1] {
					until, is = max(until, x[1]), true
				}
			}
			return until, is
		}
		got := 0.0
		for at := first + float64(i); at <= playedDays; at += 5 {
			if _, is := in(unread, at); is {
				continue
			}
			if gone, is := d.deleted[name]; is && at > gone {
				break
			}
			by := at
			if until, is := in(late, at); is {
				by = until
			}
			if at > d.off[0] && at < d.off[1] {
				by = max(by, d.off[1])
			}
			got = max(got, by) // they come in order
			d.polls[name] = append(d.polls[name], delivery{at: at, by: got})
		}
	}

	slices.Sort(d.lost)
	for name, polls := range d.polls {
		for i := range polls {
			polls[i].there = slices.ContainsFunc(d.heard[name], func(x [2]float64) bool { return polls[i].at >= x[0] && polls[i].at <= x[1] })
		}
	}
	return d
}

// got are the readings of a switch that ingest has by some moment.
func (d *days) got(name string, now float64) []delivery {
	n, _ := slices.BinarySearchFunc(d.polls[name], now, func(p delivery, now float64) int {
		if p.by <= now {
			return -1
		}
		return 1
	})
	return d.polls[name][:n]
}

// known is what's in the database at some moment. Of each table, tidied is the reading before which everything was deleted. all leaves it
// all in, also what was on switches that are deleted.
func (d *days) known(now float64, tidied map[string]float64, all bool) known {
	k := known{MAC: "mac", Unread: map[table][]span{}, Links: map[place]link{}}
	for name, site := range switches {
		if at, is := d.deleted[name]; is && at <= now && !all {
			continue
		}
		polls := d.got(name, now)
		if len(polls) == 0 {
			continue
		}
		t := table{Switch: name}
		oldest := 0
		for polls[oldest].at < tidied[name] {
			oldest++
		}
		times := make([]time.Time, 0, len(polls)-oldest)
		for _, p := range polls[oldest:] {
			times = append(times, at(p.at))
		}
		k.Unread[t] = unreadIn(times, 5*time.Minute)
		flush := func(first, last int) {
			// The rows of runs and of readings are deleted one after the other, and a reading can come in between.
			if polls[last].at < tidied[name]-5 {
				return
			}
			x := run{Table: t, Place: place{name, "1"}, Site: site, Exact: name == "desk", First: at(polls[first].at), Last: at(polls[last].at), There: last == len(polls)-1, Oldest: at(polls[oldest].at), Newest: at(polls[len(polls)-1].at), Every: 5 * time.Minute}
			if first > oldest {
				x.Before = at(polls[first-1].at)
			}
			if last < len(polls)-1 {
				x.After = at(polls[last+1].at)
			}
			k.Runs = append(k.Runs, x)
		}
		first := -1
		for i, p := range polls {
			if p.there && first < 0 {
				first = i
			}
			if !p.there && first >= 0 {
				flush(first, i-1)
				first = -1
			}
		}
		if first >= 0 {
			flush(first, len(polls)-1)
		}
	}
	slices.SortStableFunc(k.Runs, func(a, b run) int { return a.First.Compare(b.First) })
	l := link{Up: true, Read: at(now)}
	for _, m := range d.lost {
		if m <= now {
			l.Lost = append(l.Lost, span{at(m), at(m)})
		}
	}
	for _, o := range d.others {
		if !o.First.After(at(now)) && !o.Last.Before(at(tidied["desk"])) {
			l.On = append(l.On, o)
		}
	}
	k.Links[place{"desk", "1"}] = l
	for _, s := range d.signs {
		if s.by <= now {
			k.SignIns = append(k.SignIns, at(s.at))
		}
	}
	return k
}

// wrong says what's wrong with times by themselves, or "".
func wrong(list []Time) string {
	for i, t := range list {
		switch {
		case t.Heard.Before(t.From), !t.open() && t.Until.Before(t.Heard):
			return "a time ends before it begins"
		case i > 0 && list[i-1].open() && t.open():
			return "two are open at once"
		case i > 0 && (list[i-1].open() || list[i-1].Until.After(t.From)):
			return "two times overlap"
		}
	}
	return ""
}

// beyond says where a list has the device although another one hasn't.
func beyond(list, truth []Time) string {
	for _, t := range list {
		if !slices.ContainsFunc(truth, func(o Time) bool { return !t.From.Before(o.From) && !t.Heard.After(o.Heard) }) {
			return said([]Time{t})
		}
	}
	return ""
}

// Random weeks are written down hour by hour, from what's left of the readings each time. That has to come to the same as one look at
// everything at once. If a switch is deleted, some of it can be missing, but nothing can be made up.
//
// It plays the same weeks each time, for ten seconds, and 20 of them at least: a machine can be busy, and the race detector is slow. PANOPTES_WEEKS
// plays that many, however long it takes, from the seed PANOPTES_FIRST_WEEK on, and PANOPTES_WEEK only the one with that seed.
func TestRandomDays(t *testing.T) {
	t.Parallel()
	const atLeast, side = 20, 4
	first, weeks, until := uint64(0), uint64(math.MaxUint32), time.Now().Add(10*time.Second)
	if n, err := strconv.ParseUint(os.Getenv("PANOPTES_WEEKS"), 10, 32); err == nil {
		weeks, until = n, time.Time{}
	}
	if n, err := strconv.ParseUint(os.Getenv("PANOPTES_FIRST_WEEK"), 10, 63); err == nil {
		first = n
	}
	if n, err := strconv.ParseUint(os.Getenv("PANOPTES_WEEK"), 10, 64); err == nil {
		first, weeks, until = n, 1, time.Time{}
	}
	var mu sync.Mutex
	var all sync.WaitGroup
	next, found := uint64(0), map[string]int{}
	take := func() (seed uint64, is bool) {
		mu.Lock()
		defer mu.Unlock()
		if next >= weeks || !until.IsZero() && next >= atLeast && time.Now().After(until) {
			return 0, false
		}
		next++
		return first + next - 1, true
	}
	for range side {
		all.Go(func() {
			for seed, is := take(); is; seed, is = take() {
				if what, how := newDays(seed).play(); what != "" {
					mu.Lock()
					if found[what]++; found[what] <= 3 {
						t.Errorf("seed %d: %s", seed, how)
					}
					mu.Unlock()
				}
			}
		})
	}
	all.Wait()
	t.Logf("played %d weeks, from seed %d", next, first)
	if len(found) > 0 {
		t.Errorf("of %d weeks: %v", next, found)
	}
}

func (d *days) play() (what, how string) {
	var stored []Time
	tidied := map[string]float64{}
	log := fmt.Sprintf("deleted %v, off %v", d.deleted, d.off)
	one := os.Getenv("PANOPTES_WEEK") != ""
	if one {
		fmt.Printf("%s, lost %v, signs %v, others %d\n", log, d.lost, d.signs, len(d.others))
		for _, o := range d.others {
			fmt.Printf("  another one: %v to %v\n", o.First.Sub(start).Minutes(), o.Last.Sub(start).Minutes())
		}
		for _, r := range d.known(d.end, nil, true).Runs {
			came := 0.0
			for _, p := range d.polls[r.Place.Switch] {
				if at(p.at).Equal(r.First) {
					came = p.by
				}
			}
			fmt.Printf("  %s: %v to %v, known at %v\n", r.Place.Switch, r.First.Sub(start).Minutes(), r.Last.Sub(start).Minutes(), came)
		}
	}
	last := 0.0
	for now := hour; now <= d.end; now += hour {
		if now > d.off[0] && now < d.off[1] {
			continue
		}
		last = now
		before := stored
		stored = d.hourly(stored, now, tidied)
		if one && said(before) != said(stored) {
			fmt.Printf("%v: %s\n", now, said(stored[max(len(stored)-4, 0):]))
		}
		if bad := wrong(stored); bad != "" {
			return bad, fmt.Sprintf("after hour %v, %s (%s):\n  was %s\n   is %s", now/hour, bad, log, said(before), said(stored))
		}
		truth := d.known(now, nil, true).times(at(now))
		if made := beyond(stored, truth); made != "" {
			return "something is made up", fmt.Sprintf("after hour %v, %s is made up (%s):\n  was %s\n   is %s\n want %s", now/hour, made, log, said(before), said(stored), said(truth))
		}
		for name := range switches {
			if polls := d.got(name, now); len(polls) > 0 {
				tidied[name] = max(tidied[name], polls[len(polls)-1].at-tablesKept.Minutes())
			}
		}
	}
	if want := said(d.known(last, nil, true).times(at(last))); len(d.deleted) == 0 && said(stored) != want {
		return "it isn't the same as everything at once", fmt.Sprintf("in the end (%s):\n   is %s\n want %s", log, said(stored), want)
	}
	return "", ""
}
