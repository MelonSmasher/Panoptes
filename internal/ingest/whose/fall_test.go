package whose

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// With each new day, the oldest one that counts goes. If somebody got to 80 % only back then, and has had between 60 and 80 % since,
// they can stop being named by that alone. This counts how often, against all that a new sign-in changes, and against somebody who
// has every day there ever was.
func TestWhatFallsOutHardlyEverChangesAName(t *testing.T) {
	t.Parallel()
	type counts struct{ devices, days, changes, fell, touched, other, short int }
	all := make(chan counts, lives)
	t.Run("worlds", func(t *testing.T) {
		each(t, func(t *testing.T, r *rand.Rand) {
			st := newStore()
			for _, s := range random(r, "a", 1000) {
				st.add(s.SignIn)
			}
			signIns := append([]SignIns(nil), st.facts("a").Days...)
			slices.SortFunc(signIns, func(a, b SignIns) int { return int(a.Day - b.Day) })
			var days []Day
			by := map[Day][]SignIns{}
			for _, s := range signIns {
				if by[s.Day] == nil {
					days = append(days, s.Day)
				}
				by[s.Day] = append(by[s.Day], s)
			}
			now, c, before := begins.AddDate(10, 0, 0), counts{devices: 1}, ""
			name := func(from, to, kept int) string {
				var some []SignIns
				for _, d := range days[max(0, from):to] {
					some = append(some, by[d]...)
				}
				return replay(some, Settings{}, time.Time{}, "", false, now, kept).is.who
			}
			for i := range days {
				if i < Kept {
					continue // nothing has fallen out yet
				}
				if before == "" {
					before = name(i-Kept, i, Kept)
				}
				after, with := name(i+1-Kept, i+1, Kept), name(i-Kept, i+1, Kept+1)
				c.days++
				if after != before {
					c.changes++
				}
				if after != with {
					c.fell++
				}
				// With 40 days it does happen, so this would notice.
				if name(i+1-40, i+1, 40) != name(i-40, i+1, 41) {
					c.short++
				}
				if after != name(0, i+1, len(days)) {
					c.other++
				}
				before = after
			}
			if c.fell > 0 {
				c.touched = 1
			}
			all <- c
		})
	})
	close(all)
	var sum counts
	for c := range all {
		sum = counts{sum.devices + c.devices, sum.days + c.days, sum.changes + c.changes, sum.fell + c.fell, sum.touched + c.touched, sum.other + c.other, sum.short + c.short}
	}
	t.Logf("FALLS %d devices, %d days with a sign-in after the first %d: the name changed %d times, %d of them only because the oldest day fell out, on %d devices. On %d days, whoever knows all days ever would have named another. If only 40 days counted, it would be %d times",
		sum.devices, sum.days, Kept, sum.changes, sum.fell, sum.touched, sum.other, sum.short)
	if sum.short == 0 {
		t.Error("nothing here could have changed a name by falling out")
	}
	if sum.days == 0 || sum.fell*1000 > 3*sum.days {
		t.Errorf("that's more than 3 of 1,000 days")
	}
}

// As long as nobody signs in, no answer changes but one: that a second computer hasn't been there for 14 days yet. Then it was one that
// was set up again.
func TestOnlySignInsChangeAnything(t *testing.T) {
	t.Parallel()
	each(t, func(t *testing.T, r *rand.Rand) {
		st, set := newStore(), randomSet(r)
		length := 30 + r.IntN(500)
		at := begins.AddDate(0, 0, length+1)
		for _, s := range random(r, "a", length) {
			st.add(s.SignIn)
			if s.At.After(at) {
				at = s.At.Add(time.Hour)
			}
		}
		is := Work(st.facts("a"), set, at)
		if is.Anew {
			at = at.Add(comeBack)
			is = Work(st.facts("a"), set, at)
		}
		for _, later := range []int{1, 20, 76, 100, 500, 3000} {
			if a := Work(st.facts("a"), set, at.AddDate(0, 0, later)); told(a) != told(is) {
				t.Fatalf("%d days later:\n got %+v\nwant %+v", later, told(a), told(is))
			}
		}
	})
}

// A telephone that makes up another MAC address for each connection is another device each time, and none of them gets more than a few
// days. Nobody is its main user then. Only if it's personal is it somebody's: the first one's, as with any other.
func TestAMACForAFewDays(t *testing.T) {
	t.Parallel()
	for n := 1; n < enoughDays; n++ {
		l := example()
		l.comes("sam", "east", "Staff", 8, daysOf(1, n)...)
		for _, day := range []int{n, n + 200} {
			if a := l.until(t, day); a.Person != "" || a.Use != Early || a.Ownership != Unknown || a.Days != n {
				t.Errorf("%d days, on day %d: %+v", n, day, a)
			}
		}
		l = example()
		l.comes("sam", "east", "Own", 8, daysOf(1, n)...)
		if a := l.until(t, n); a.Person != "sam" || a.Use != Early || a.Ownership != Personal {
			t.Errorf("%d days, personal: %+v", n, a)
		}
	}
}
