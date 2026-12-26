package results

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestChoose(t *testing.T) {
	t.Parallel()
	line := func(names ...string) (list []due) {
		for _, n := range names {
			d := due{device: n, space: "lan", reason: "scheduled", first: strings.HasPrefix(n, "new")}
			if strings.HasPrefix(n, "asked") {
				d.reason = "requested"
			}
			if _, space, ok := strings.Cut(n, "@"); ok {
				d.space = space
			}
			d.lane = lane{space: d.space}
			list = append(list, d)
		}
		return list
	}
	for _, c := range []struct {
		what                    string
		places                  int
		out                     out
		first, ordinary, oldest []due
		want                    string
	}{
		{"one place is left to new devices", 4, out{}, nil, line("a", "b", "c", "d"), line("a", "b", "c", "d"), "a b c"},
		{"and a new one gets it", 4, out{all: 3, ordinary: 3}, line("new1", "new2"), line("a"), line("a"), "new1"},
		{"new ones come before the others", 4, out{}, line("new1", "new2"), line("a", "b", "c"), line("a", "b", "c"), "new1 new2 a b"},
		{"but after what a person asked for", 4, out{}, line("new1"), line("asked1", "a"), line("a", "asked1"), "asked1 new1 a"},
		{"which doesn't get the last place either", 4, out{all: 3, ordinary: 3}, nil, line("asked1"), line("asked1"), ""},
		{"a worker with one place does ordinary jobs too", 1, out{}, nil, line("a", "b"), line("a", "b"), "a"},
		{"unless somebody is new", 1, out{}, line("new1"), line("a"), line("a"), "new1"},
		{"one in five goes by age", 6, out{}, line("new1", "new2", "new3", "new4", "new5", "new6"), line("changed", "old"), line("old", "changed"), "new1 new2 new3 new4 old! new5"},
		{"across transactions", 2, out{since: 4}, line("new1"), line("changed", "old"), line("old", "changed"), "old! new1"},
		{"and is made up for later if there was no place", 4, out{all: 3, ordinary: 3, since: 9}, line("new1"), line("a"), line("a"), "new1"},
		{"nothing if all is full", 4, out{all: 4, ordinary: 2}, line("new1"), line("a"), line("a"), ""},
		{"nothing more where no worker has a place", 8, out{all: 4, ordinary: 4, at: map[lane]int{{space: "lab"}: 4}}, line("new1@lab"), line("a@lab", "b"), line("a@lab", "b"), "b"},
	} {
		if c.out.at == nil {
			c.out.at = map[lane]int{}
		}
		circle := &circle{places: c.places, at: map[lane]int{{space: "lan"}: c.places, {space: "lab"}: 4}}
		var got []string
		for _, d := range circle.choose(&c.out, c.first, c.ordinary, c.oldest) {
			name := d.device
			if d.byAge {
				name += "!"
			}
			got = append(got, name)
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: got %q, want %q", c.what, s, c.want)
		}
	}
}

// How many of the devices go first that turn up in one network, one every so often, and when people are told.
func TestAllowance(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what         string
		every        time.Duration
		n            int
		min, max     int
		told         int
		toldAt       int // which device it is that people hear with
		fromAll      int // how many come out of the organization's allowance, at least
		networksLeft bool
	}{
		{what: "30 at once", every: 0, n: 100, min: 30, max: 30, told: 1, toldAt: 30, fromAll: 25},
		{what: "a few now and then", every: 10 * time.Minute, n: 500, min: 500, max: 500},
		{what: "one a minute, for a day", every: time.Minute, n: 1440, min: 1400, max: 1440, told: 1, toldAt: 180, fromAll: 1200},
		{what: "two a minute", every: 30 * time.Second, n: 600, min: 320, max: 340, told: 1, toldAt: 58, fromAll: 280},
	} {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		a := &allowance{now: firstAtOnce, free: freeAtOnce, steady: steadyAtOnce, at: now}
		all := &allowance{now: 1e9, at: now}
		first, told, toldAt := 0, 0, 0
		for i := range c.n {
			a.fill(now, firstAtOnce, firstPerHour)
			if a.take(all) {
				first++
			}
			if a.news(now) {
				if told++; told == 1 {
					toldAt = i + 1
				}
			}
			now = now.Add(c.every)
		}
		fromAll := int(1e9 - all.now)
		if first < c.min || first > c.max || told != c.told || toldAt < c.toldAt*9/10 || toldAt > c.toldAt*11/10+1 || fromAll < c.fromAll {
			t.Errorf("%s: %d go first, %d of them out of everybody's, and people are told %d times, with number %d", c.what, first, fromAll, told, toldAt)
		}
	}

	// One network can't use up what the others get.
	now := time.Now()
	all := &allowance{now: 0, at: now}
	quiet := &allowance{now: firstAtOnce, free: freeAtOnce, steady: steadyAtOnce, at: now}
	if got := fmt.Sprint(quiet.take(all), quiet.take(all), quiet.take(all), quiet.take(all), quiet.take(all), quiet.take(all)); got != "true true true true true false" {
		t.Errorf("with nothing left for the organization, a network's first devices go first: %s", got)
	}

	// People hear of it again only once there has been plenty, and not on the same day.
	a := &allowance{now: 0, steady: steadyAtOnce, at: now}
	if !a.news(now) || a.news(now) {
		t.Error("people aren't told once")
	}
	a.fill(now.Add(3*time.Hour), firstAtOnce, firstPerHour)
	if a.news(now.Add(3*time.Hour)) || a.told == nil {
		t.Error("that's forgotten after three hours")
	}
	a.fill(now.Add(25*time.Hour), firstAtOnce, firstPerHour)
	if a.news(now.Add(25*time.Hour)) || a.told != nil {
		t.Error("that isn't forgotten after a day")
	}
}
