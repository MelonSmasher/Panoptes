package whose

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/whose/reference"
)

var begins = time.Date(2026, 9, 7, 0, 0, 0, 0, time.UTC)

// arrival is a sign-in, and when it gets here.
type arrival struct {
	reference.SignIn
	here time.Time
}

// place is where a server knows an account.
type place struct {
	server, mac, who string
	computer         bool
}

// store has what the database has: days go by count, and what's known of each account stays.
type store struct {
	days     map[place]map[Day]map[string]*SignIns // by policy
	accounts map[place]*Account
	taken    map[string]time.Time // by MAC address
	split    map[string]bool
	skipped  map[string]time.Time
	gap      time.Time
	// dropped says that an account's days went because it's too far behind. The reference knows them still.
	dropped bool
}

func newStore() *store {
	return &store{days: map[place]map[Day]map[string]*SignIns{}, accounts: map[place]*Account{}, taken: map[string]time.Time{}, split: map[string]bool{}, skipped: map[string]time.Time{}}
}

func (st *store) add(s reference.SignIn) {
	at := place{s.Server, s.Address, s.Who, s.Computer}
	a := st.accounts[at]
	if a == nil {
		a = &Account{Server: s.Server, MAC: s.Address, Key: s.Who, Name: s.Who, Computer: s.Computer, First: s.At, Last: s.At, Whole: true}
		st.accounts[at] = a
	}
	if s.At.Before(a.First) {
		a.First = s.At
	}
	if s.At.After(a.Last) {
		a.Last = s.At
	}
	if s.Computer {
		return
	}
	if st.days[at] == nil {
		st.days[at] = map[Day]map[string]*SignIns{}
	}
	day := DayOf(s.At)
	if st.days[at][day] == nil {
		st.days[at][day] = map[string]*SignIns{}
	}
	row := st.days[at][day][s.Policy]
	if row == nil {
		row = &SignIns{Policy: Policy{s.Server, s.Policy}, MAC: s.Address, Person: s.Who, Day: day, First: s.At, Last: s.At}
		st.days[at][day][s.Policy] = row
	}
	if s.At.Before(row.First) {
		row.First = s.At
	}
	if s.At.After(row.Last) {
		row.Last = s.At
	}
}

// prune does what the hourly run does with the days.
func (st *store) prune(set Settings) {
	newest := map[string]time.Time{}
	for at, a := range st.accounts {
		if !at.computer && !set.LeftOut[at.who] && a.Last.After(newest[at.mac]) {
			newest[at.mac] = a.Last
		}
	}
	for at, days := range st.days {
		all := slices.Sorted(maps.Keys(days))
		n := max(0, len(all)-Kept)
		if last, ok := newest[at.mac]; ok && last.Sub(st.accounts[at].Last) > Behind {
			n, st.dropped = len(all), st.dropped || len(all) > 0
		}
		for _, d := range all[:n] {
			delete(days, d)
			st.accounts[at].Whole = false
		}
	}
}

// deleteServer takes away all that a server has said, and marks where it was.
func (st *store) deleteServer(server string, now time.Time) {
	for at := range st.accounts {
		if at.server == server {
			st.taken[at.mac] = now
			delete(st.accounts, at)
			delete(st.days, at)
		}
	}
}

// facts are what's known of a device with these MAC addresses.
func (st *store) facts(macs ...string) (f Facts) {
	for at, days := range st.days {
		if slices.Contains(macs, at.mac) {
			for _, day := range days {
				for _, row := range day {
					f.Days = append(f.Days, *row)
				}
			}
		}
	}
	for at, a := range st.accounts {
		if slices.Contains(macs, at.mac) {
			f.Accounts = append(f.Accounts, *a)
		}
	}
	for _, mac := range macs {
		if st.taken[mac].After(f.Taken) {
			f.Taken = st.taken[mac]
		}
		if st.skipped[mac].After(f.Skipped) {
			f.Skipped = st.skipped[mac]
		}
	}
	f.Gap = st.gap
	return f
}

// told is an answer in the reference's words.
func told(a Answer) reference.Answer {
	out := reference.Answer{Whose: string(a.Ownership), Use: string(a.Use), Adapter: a.Use == Adapter, Anew: a.Anew, Named: a.Person, Points: a.PersonDays, Days: a.Days}
	if a.Computer != nil {
		out.Computer = a.Computer.Key
	}
	if a.Use == Adapter {
		out.Use = ""
	}
	return out
}

// randomSet makes up what administrators have said.
func randomSet(r *rand.Rand) Settings {
	set := Settings{Personal: map[Policy]bool{{"east", "Own"}: true, {"west", "Own"}: r.IntN(3) > 0}, LeftOut: map[string]bool{}}
	for _, who := range []string{"kiosk", "jo"} {
		if r.IntN(4) == 0 {
			set.LeftOut[who] = true
		}
	}
	if n := r.IntN(3); n > 0 {
		yes := n == 1
		set.OnlyCompanyComputers = &yes
	}
	return set
}

// random makes up the sign-ins on one MAC address over some months, with habits, breaks, and servers that send late.
func random(r *rand.Rand, mac string, length int) (all []arrival) {
	one := func(list ...string) string { return list[r.IntN(len(list))] }
	busy := []int{100, 70, 25, 6}[r.IntN(4)] // on how many of a hundred days there's anybody
	others := r.IntN(60)
	usual, policies := one("sam", "alma", "jo", "kiosk"), []string{"Own", "Own", "Own", "Staff"}[r.IntN(4):]
	pcs := [][]string{nil, nil, {"PC-1$"}, {"PC-1$", "PC-1$", "PC-1$", "PC-2$"}, {"PC-1$", "PC-2$"}}[r.IntN(5)]
	pc := "PC-1$"
	for d := r.IntN(30); d < length; d++ {
		if r.IntN(60) == 0 {
			d += r.IntN(130) // a break
		}
		if r.IntN(25) == 0 { // somebody else has it now, or it goes about differently
			usual, others = one("sam", "alma", "jo", "kiosk"), r.IntN(60)
		}
		if r.IntN(70) == 0 { // it's set up again
			pc = "PC-" + strconv.Itoa(3+r.IntN(3)) + "$"
		}
		if r.IntN(100) >= busy {
			continue
		}
		for range 1 + r.IntN(3) {
			// Between one and eleven at night, so that nothing is right after midnight, when servers are deleted here.
			s := reference.SignIn{At: begins.AddDate(0, 0, d).Add(time.Hour + time.Duration(r.IntN(22*60*60))*time.Second), Address: mac, Server: one("east", "east", "west"), Policy: one(policies...), Who: usual}
			switch {
			case pcs != nil && r.IntN(5) == 0:
				s.Computer, s.Policy = true, ""
				if s.Who = one(pcs...); s.Who == "PC-1$" {
					s.Who = pc
				}
			case r.IntN(100) < others:
				s.Who = one("sam", "alma", "jo", "kiosk")
			}
			late := time.Duration(0)
			if r.IntN(3) == 0 {
				late = time.Duration(r.IntN(7*24*60)) * time.Minute
			}
			all = append(all, arrival{s, s.At.Add(late)})
		}
	}
	return all
}

// lives is how many worlds each test makes up. PANOPTES_WHOSE_LIVES has it try more.
var lives = func() uint64 {
	if n, err := strconv.ParseUint(os.Getenv("PANOPTES_WHOSE_LIVES"), 10, 32); err == nil {
		return n
	}
	return 60
}()

// each runs a test for many random worlds. The number of one that fails is enough to have it again.
func each(t *testing.T, f func(*testing.T, *rand.Rand)) {
	t.Helper()
	for seed := range lives {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			f(t, rand.New(rand.NewPCG(seed, 7))) //nolint:gosec // it has to be the same each time
		})
	}
}

// Whatever happens to devices, to servers and to what administrators say, the answer is the one of somebody who has all the
// sign-ins that there ever were, and works it out as if everything had always been like that.
func TestTheRulesAgreeWithTheReference(t *testing.T) {
	t.Parallel()
	seen := make(chan reference.Answer, 1<<20)
	var spoke atomic.Int64 // how often a gap spoke against personal
	t.Run("worlds", func(t *testing.T) {
		each(t, func(t *testing.T, r *rand.Rand) {
			macs, length := []string{"a", "b", "c"}, 60+r.IntN(400)
			var coming []arrival
			for _, mac := range macs {
				coming = append(coming, random(r, mac, length)...)
			}
			slices.SortStableFunc(coming, func(a, b arrival) int { return a.here.Compare(b.here) })
			st, ever, taken := newStore(), []reference.SignIn(nil), map[string]time.Time{}
			set, said := randomSet(r), []Ownership{"", "", "", Company, Personal}[r.IntN(5)]
			for day := 0; day < length+120; day++ {
				now := begins.AddDate(0, 0, day)
				if r.IntN(90) == 0 { // somebody deletes a server. It can come back, with a new key
					server := []string{"east", "west"}[r.IntN(2)]
					for _, s := range ever {
						if s.Server == server {
							taken[s.Address] = now
						}
					}
					ever = slices.DeleteFunc(ever, func(s reference.SignIn) bool { return s.Server == server })
					st.deleteServer(server, now)
				}
				if r.IntN(40) == 0 {
					set = randomSet(r)
				}
				now = now.Add(23*time.Hour + 30*time.Minute)
				for len(coming) > 0 && !coming[0].here.After(now) {
					// What's sent for the time before the server was deleted is refused with its old key.
					if s := coming[0].SignIn; r.IntN(400) == 0 { // the import leaves it out, and only says when it was
						if s.At.After(st.skipped[s.Address]) {
							st.skipped[s.Address] = s.At
						}
					} else if s.At.After(taken[s.Address]) {
						ever = append(ever, s)
						st.add(s)
					}
					coming = coming[1:]
				}
				if r.IntN(3) > 0 { // the run doesn't have to be each day
					st.prune(set)
				}
				if st.dropped {
					return // the reference still knows who had it more than 400 days ago
				}
				if r.IntN(4) > 0 {
					continue
				}
				// Devices are merged and taken apart all the time, and none of that leaves anything behind.
				some := [][]string{{"a"}, {"b"}, {"a", "b"}, {"a", "b", "c"}, {"b", "c"}}[r.IntN(5)]
				f := st.facts(some...)
				f.Said, f.Split = said, r.IntN(8) == 0
				w := reference.World{Missing: f.Split, Now: now, OnlyCompanyComputers: set.OnlyCompanyComputers, Personal: map[[2]string]bool{}, LeftOut: set.LeftOut, Said: string(said)}
				for p, yes := range set.Personal {
					w.Personal[[2]string{p.Server, p.Name}] = yes
				}
				for _, mac := range some {
					if st.skipped[mac].After(w.Skipped) {
						w.Skipped = st.skipped[mac]
					}
					if taken[mac].After(w.TakenAway) {
						w.TakenAway = taken[mac]
					}
				}
				var theirs []reference.SignIn
				for _, s := range ever {
					if slices.Contains(some, s.Address) {
						theirs = append(theirs, s)
					}
				}
				got, want := told(Work(f, set, now)), reference.Of(theirs, w)
				if got.Use == "shared" && got.Named != "" {
					t.Fatalf("%v on day %d is shared, and it's somebody's: %+v", some, day, got)
				}
				if got != want {
					t.Fatalf("%v on day %d:\n got %+v\nwant %+v", some, day, got, want)
				}
				seen <- got
				// The same with a gap in a server's log some days ago. The day says which, so that the worlds stay what they are.
				f.Gap = now.AddDate(0, 0, -day*7%110)
				w.Gap = f.Gap
				with, want := told(Work(f, set, now)), reference.Of(theirs, w)
				if with != want {
					t.Fatalf("%v on day %d, with a gap until %v:\n got %+v\nwant %+v", some, day, f.Gap, with, want)
				}
				if with.Whose != got.Whose {
					if got.Whose != "personal" || with.Whose != "unknown" {
						t.Fatalf("%v on day %d: a gap makes %+v of %+v", some, day, with, got)
					}
					spoke.Add(1)
				}
			}
		})
	})
	close(seen)
	if spoke.Load() == 0 {
		t.Error("no gap ever made a difference")
	}
	// If the random worlds never came to some answer, this test wouldn't say much.
	kinds := map[string]int{}
	for a := range seen {
		kinds[a.Whose]++
		kinds[cmp.Or(a.Use, "nobody")]++
		if a.Adapter {
			kinds["adapter"]++
		}
		if a.Anew {
			kinds["set up anew"]++
		}
		if a.Use == "main" && a.Points*100 < 80*a.Days {
			kinds["a main user of under 80 %"]++
		}
		if a.Whose == "personal" && a.Named == "" && a.Days >= 5 {
			kinds["personal without an owner"]++
		}
		if a.Use == "early" && a.Named != "" {
			kinds["the first one, in the first days"]++
		}
	}
	for _, kind := range []string{"company", "personal", "unknown", "main", "shared", "early", "nobody", "adapter", "set up anew", "a main user of under 80 %", "personal without an owner", "the first one, in the first days"} {
		if kinds[kind] == 0 {
			t.Errorf("%q came up only %d times: %v", kind, kinds[kind], kinds)
		}
	}
}

// In whatever order sign-ins arrive, and however often somebody has thrown away what's too much meanwhile, the answer is the same.
func TestTheOrderOfArrivalChangesNothing(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, r *rand.Rand) {
		all, set := random(r, "a", 300), randomSet(r)
		one, other := newStore(), newStore()
		for i := range all {
			one.add(all[i].SignIn)
			other.add(all[len(all)-1-i].SignIn)
			if r.IntN(20) == 0 {
				one.prune(set)
			}
		}
		one.prune(set)
		other.prune(set)
		now := begins.AddDate(0, 0, 320)
		if a, b := told(Work(one.facts("a"), set, now)), told(Work(other.facts("a"), set, now)); a != b {
			t.Errorf("one order: %+v\n  another: %+v", a, b)
		}
	})
}

// Neither time, nor somebody who deletes a server or leaves out an account, makes a device personal. Only a new sign-in does, or an
// administrator who says so of a policy. And nobody is ever named who's left out.
func TestWhatIsMissingMakesNothingPersonal(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, r *rand.Rand) {
		st, set := newStore(), randomSet(r)
		for _, s := range random(r, "a", 30+r.IntN(200)) {
			st.add(s.SignIn)
		}
		st.prune(set)
		cut := begins.AddDate(0, 0, 240)
		before := Work(st.facts("a"), set, cut)
		switch r.IntN(4) {
		case 0:
			st.deleteServer("west", cut)
		case 2:
			st.gap = cut.AddDate(0, 0, -r.IntN(100))
		case 1:
			set.LeftOut = map[string]bool{"kiosk": true, "sam": r.IntN(2) == 0, "jo": set.LeftOut["jo"], "alma": r.IntN(2) == 0}
		}
		for _, later := range []int{0, 10, 100, 1000} {
			a := Work(st.facts("a"), set, cut.AddDate(0, 0, later))
			if a.Ownership == Personal && before.Ownership != Personal {
				t.Fatalf("it's personal %d days later: %+v\nbefore: %+v", later, a, before)
			}
			if set.LeftOut[a.Person] {
				t.Fatalf("it's somebody's who's left out: %+v", a)
			}
		}
	})
}
