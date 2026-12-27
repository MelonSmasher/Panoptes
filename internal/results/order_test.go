package results

import (
	"fmt"
	"maps"
	"slices"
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
			d.shut = strings.HasPrefix(n, "shut")
			if site, _, ok := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(n, "new"), "asked"), "/"); ok {
				d.site = site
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
		{"two sites take turns", 6, out{}, nil, line("x/1", "x/2", "x/3", "x/4", "y/1", "y/2", "y/3"), line("x/1", "x/2", "x/3", "x/4", "y/1", "y/2", "y/3"), "x/1 y/1 x/2 y/2 x/3!"},
		{"the one with fewer jobs out comes first", 6, out{all: 2, ordinary: 2, sites: map[string]*turn{"x": {out: 2}}}, nil, line("x/1", "x/2", "y/1", "y/2", "y/3"), nil, "y/1 y/2 x/1"},
		{"then the one that has used less time", 2, out{sites: map[string]*turn{"x": {used: time.Hour}, "y": {used: time.Minute}}}, nil, line("x/1", "y/1"), nil, "y/1"},
		{"new ones are first at their own site", 6, out{}, line("newx/1", "newx/2"), line("y/1", "y/2"), nil, "newx/1 y/1 newx/2 y/2"},
		{"what a person asks for comes before all sites", 6, out{sites: map[string]*turn{"x": {out: 9}}}, nil, line("askedx/1", "x/2", "y/1", "y/2"), nil, "askedx/1 y/1 y/2 x/2"},
		{"but not every fifth time", 3, out{since: 4, sites: map[string]*turn{"x": {out: 9}}}, nil, line("askedx/1", "askedx/2", "y/1"), line("askedx/1", "askedx/2", "y/1"), "y/1! askedx/1"},
		{"whoever is in a closed network gets what's left", 6, out{}, nil, line("shut/1", "x/1", "y/1", "y/2"), nil, "x/1 y/1 y/2 shut/1"},
		{"but a person doesn't wait for that", 3, out{}, nil, line("askedx/1", "shut/1"), nil, "askedx/1 shut/1"},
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

func TestStandings(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	now := at(120)
	job := func(site string, waited, issued, ended int) pastJob {
		return pastJob{site: site, waited: at(waited), issued: at(issued), ended: at(ended), out: ended == 120}
	}
	refused := func(site string, from int) (list []pastJob) {
		for i := range closedAfter {
			j := job(site, 0, from+2*i, from+2*i+1)
			j.refused = true
			list = append(list, j)
		}
		return list
	}
	for _, c := range []struct {
		what  string
		jobs  []pastJob
		since map[string]int
		want  string
	}{
		{"nobody has had a job", nil, map[string]int{"a": 0, "b": 100}, "a 0s, b 0s"},
		{"both have been waiting since the beginning", []pastJob{job("a", 0, 0, 30), job("b", 0, 30, 40)}, map[string]int{"a": 0, "b": 0}, "a 30m0s, b 10m0s"},
		{"what a site had while it was the only one doesn't count against it", []pastJob{job("a", 0, 0, 60), job("a", 0, 60, 90)}, map[string]int{"a": 0, "b": 60}, "a 1h30m0s, b 1h0m0s"},
		{"a third one changes nothing between the two", []pastJob{job("a", 0, 0, 60), job("b", 0, 60, 70)}, map[string]int{"a": 0, "b": 0, "c": 110}, "a 1h0m0s, b 10m0s, c 10m0s"},
		{"whoever has been waiting longest is somebody else each time", []pastJob{job("a", 0, 0, 30), job("b", 1, 30, 31), job("b", 2, 31, 32), job("b", 3, 32, 33)}, map[string]int{"a": 0, "b": 4}, "a 30m0s, b 4m0s"},
		{"after a break, it begins anew", []pastJob{job("a", 0, 0, 100), job("b", 0, 0, 1)}, map[string]int{"a": 0, "b": 90}, "a 1h40m0s, b 1h30m0s"},
		{"so it does if nobody got in there", append(refused("b", 50), job("a", 0, 0, 100)), map[string]int{"a": 0, "b": 0}, "a 1h40m0s, b 59m0s"},
		{"not if somebody got into another network meanwhile", append(refused("b", 50), job("a", 0, 0, 100), job("b", 0, 45, 70)), map[string]int{"a": 0, "b": 0}, "a 1h40m0s, b 30m0s"},
		{"a job that's out counts until now", []pastJob{job("a", 0, 100, 120)}, map[string]int{"a": 0, "b": 0}, "a 20m0s (1 out), b 0s"},
	} {
		since := map[string]time.Time{}
		for site, m := range c.since {
			since[site] = at(m)
		}
		turns := standings(c.jobs, since, now, 8*time.Hour)
		var got []string
		for _, site := range slices.Sorted(maps.Keys(turns)) {
			s := fmt.Sprintf("%s %v", site, turns[site].used)
			if n := turns[site].out; n > 0 {
				s += fmt.Sprintf(" (%d out)", n)
			}
			got = append(got, s)
		}
		if s := strings.Join(got, ", "); s != c.want {
			t.Errorf("%s: got %s, want %s", c.what, s, c.want)
		}
	}
}

// One site has jobs that take as long as any can, and the other one short ones. With one place, both get the same time, however long that goes on.
func TestStandingsWithTheLongestJobs(t *testing.T) {
	t.Parallel()
	r := &Results{cfg: Config{StartWithin: time.Hour}}
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, long := range []time.Duration{6 * time.Hour, r.longestJob()} {
		var jobs []pastJob
		had := map[string]time.Duration{}
		now := start
		for now.Sub(start) < 12*r.longestJob() { // three times as long as what counts
			turns := standings(jobs, map[string]time.Time{"long": start, "short": start}, now, r.countedFor())
			site, takes := "long", long
			a, b := candidate{due: due{site: "long", dueAt: start}, turn: turns["long"]}, candidate{due: due{site: "short", dueAt: start}, turn: turns["short"]}
			if b.before(&a) {
				site, takes = "short", 10*time.Minute
			}
			jobs = append(jobs, pastJob{site: site, waited: start, issued: now, ended: now.Add(takes)})
			had[site] += takes
			now = now.Add(takes)
		}
		if gap := (had["long"] - had["short"]).Abs(); gap > 2*long {
			t.Errorf("jobs of %v: in %v, the site with those had %v, and the other one %v", long, now.Sub(start), had["long"], had["short"])
		}
	}
}
