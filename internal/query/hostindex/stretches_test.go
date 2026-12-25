package hostindex

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/query"
)

func stretchesAsText(limits []time.Time) string {
	var out []string
	for _, l := range limits {
		out = append(out, strings.TrimSuffix(strings.TrimSuffix(l.Format("2006-01-02T15:04"), "T00:00"), "-01-01"))
	}
	return strings.Join(out, " ")
}

func TestStretches(t *testing.T) {
	t.Parallel()
	at := func(s string) time.Time {
		m, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tt := range []struct {
		first, last string
		most        int
		want        string
	}{
		{"2026-12-22T10:07:30Z", "2026-12-22T10:07:30Z", 10, "2026-12-22T10:07 2026-12-22T10:08"},
		{"2026-12-22T10:07:30Z", "2026-12-22T10:18:00Z", 3, "2026-12-22T10:05 2026-12-22T10:10 2026-12-22T10:15 2026-12-22T10:20"},
		{"2026-12-22T10:07:30Z", "2026-12-22T14:00:00Z", 3, "2026-12-22T09:00 2026-12-22T12:00 2026-12-22T15:00"},
		{"2026-12-22T10:07:30Z", "2026-12-24T00:00:00Z", 3, "2026-12-22 2026-12-23 2026-12-24 2026-12-25"},
		{"2026-12-22T10:07:30Z", "2027-01-05T00:00:00Z", 4, "2026-12-21 2026-12-28 2027-01-04 2027-01-11"},
		{"2026-10-22T10:07:30Z", "2027-01-31T23:59:59Z", 4, "2026-10-01 2026-11-01 2026-12-01 2027 2027-02-01"},
		{"2026-10-22T10:07:30Z", "2027-01-31T23:59:59Z", 2, "2026-10-01 2027 2027-04-01"},
		{"1999-10-22T10:07:30Z", "2026-01-31T23:59:59Z", 5, "1990 2000 2010 2020 2030"},
		{"1999-10-22T10:07:30Z", "2026-01-31T23:59:59Z", 1, "1000 3000"},                        // it can't be divided
		{"2026-12-20T00:00:00Z", "2026-12-26T00:00:00Z", 2, "2026-12-14 2026-12-21 2026-12-28"}, // from a Sunday
	} {
		if got := stretchesAsText(Stretches(at(tt.first), at(tt.last), tt.most)); got != tt.want {
			t.Errorf("%s to %s, in up to %d: got  %s\nwant %s", tt.first, tt.last, tt.most, got, tt.want)
		}
	}
}

func describe(stretches []Stretch) string {
	var out []string
	for _, s := range stretches {
		name := func(t time.Time) string {
			if t.IsZero() {
				return ""
			}
			return stretchesAsText([]time.Time{t})
		}
		out = append(out, name(s.From)+".."+name(s.Until))
	}
	return strings.Join(out, " ")
}

// reachOf is how far some times go, as the index would say.
func reachOf(f *query.Field, now time.Time, times ...time.Time) (r Reach) {
	from, until := usual(f, now)
	for _, t := range times {
		one := span{t, t}
		more := Reach{all: one}
		if !t.Before(earliest) && t.Before(latest) {
			more.sayable = one
		}
		if !t.Before(from) && t.Before(until) {
			more.usual = one
		}
		r = r.With(more)
	}
	return r
}

func TestReachStretches(t *testing.T) {
	t.Parallel()
	expires, seen := query.Default().Lookup("ssl.cert.expires"), query.Default().Lookup("first_seen")
	const never = "9999-12-31T23:59:59Z"
	for _, tt := range []struct {
		what  string
		field *query.Field
		most  int
		times []string
		want  string
	}{
		{"nothing", expires, 4, nil, ""},
		{"the usual", expires, 4, []string{"2027-01-05T00:00:00Z", "2028-06-05T00:00:00Z"}, "2027..2028 2028..2029"},
		{"one that never expires", expires, 4, []string{"2027-01-05T00:00:00Z", "2028-06-05T00:00:00Z", never}, "2027..2028 2028..2029 2029.."},
		{"one that expired long ago", expires, 4, []string{"1970-01-01T00:00:00Z", "2027-01-05T00:00:00Z", "2028-06-05T00:00:00Z"}, "..2027 2027..2028 2028..2029"},
		{"both, and older than any query can say", expires, 4, []string{"1950-01-01T00:00:00Z", "2027-01-05T00:00:00Z", never}, "..2027-01-05 2027-01-05..2027-01-05T00:01 2027-01-05T00:01.."},
		{"only one that never expires", expires, 4, []string{never}, "9998-12-31.."},
		{"only ones that nobody can say", expires, 4, []string{"1950-01-01T00:00:00Z", never}, "..1970 9998-12-31.."},
		{"only one from long ago", expires, 4, []string{"1969-12-31T23:59:59Z"}, "..1970"},
		{"only far ones", expires, 4, []string{"2075-01-01T00:00:00Z", "2090-01-01T00:00:00Z"}, "2075..2080 2080..2085 2085..2090 2090..2095"},
		{"only far ones, and never", expires, 4, []string{"2075-01-01T00:00:00Z", "2090-01-01T00:00:00Z", never}, "2075..2080 2080..2085 2085..2090 2090..2095 2095.."},
		{"in the seventies", expires, 2, []string{"1971-01-01T00:00:00Z", "1999-01-01T00:00:00Z"}, "..1980 1980..2000"},
		{"all of time in one", expires, 1, []string{"1971-01-01T00:00:00Z", "9000-01-01T00:00:00Z"}, "1970.."},
		{"all of time in one, and before", expires, 1, []string{"1961-01-01T00:00:00Z", "1971-01-01T00:00:00Z", "9000-01-01T00:00:00Z"}, "..1970 1970.."},
		{"up to the end", expires, 3, []string{"8500-01-01T00:00:00Z", "9998-12-30T00:00:00Z"}, "8000..9000 9000.."},
		{"seen by a wrong clock", seen, 4, []string{"1970-01-01T00:00:05Z", "2026-10-05T00:00:00Z", "2026-12-05T00:00:00Z", "2036-01-01T00:00:00Z"}, "..2026-10-01 2026-10-01..2026-11-01 2026-11-01..2026-12-01 2026-12-01..2027 2027.."},
	} {
		var times []time.Time
		for _, s := range tt.times {
			at, err := time.Parse(time.RFC3339, s)
			if err != nil {
				t.Fatal(err)
			}
			times = append(times, at)
		}
		if got := describe(reachOf(tt.field, now, times...).Stretches(tt.most)); got != tt.want {
			t.Errorf("%s: got  %s\nwant %s", tt.what, got, tt.want)
		}
	}
}

// Whatever the times are: each is in just one stretch, a query can say every one of these, and there are at
// most two more than somebody asked for.
func TestPropertyReachStretches(t *testing.T) {
	t.Parallel()
	seeds(5000, func(seed int, r *rand.Rand) {
		f := query.Default().Lookup([]string{"ssl.cert.expires", "first_seen"}[r.IntN(2)])
		var times []time.Time
		for range 1 + r.IntN(8) {
			at := []time.Time{now.Add(time.Duration(r.Int64N(int64(2*365*24*time.Hour))) - 365*24*time.Hour), now.AddDate(r.IntN(200)-100, 0, 0), earliest, latest, earliest.Add(-time.Millisecond), latest.Add(-time.Millisecond),
				time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(1900+r.IntN(8099), 1, 1, 0, 0, 0, 0, time.UTC)}[r.IntN(8)]
			times = append(times, at.Truncate(time.Millisecond))
		}
		most := 1 + r.IntN(20)
		stretches := reachOf(f, now, times...).Stretches(most)
		problem := ""
		if len(stretches) > most+2 {
			problem = "there are too many"
		}
		for _, at := range times {
			in := 0
			for _, s := range stretches {
				if (s.From.IsZero() || !at.Before(s.From)) && (s.Until.IsZero() || at.Before(s.Until)) {
					in++
				}
			}
			if in != 1 {
				problem = fmt.Sprintf("%v is in %d", at, in)
			}
		}
		for i, s := range stretches {
			if err := query.Parse(s.Clause(f), query.Options{Phase: 7}).Err(); err != nil {
				problem = fmt.Sprintf("no query can say %s: %v", s.Clause(f), err)
			}
			if i > 0 && s.From.Before(stretches[i-1].Until) || s.From.IsZero() && i > 0 || s.Until.IsZero() && i < len(stretches)-1 {
				problem = "they aren't in order"
			}
		}
		if problem != "" {
			t.Fatalf("seed %d: %s: %v, in up to %d: %s", seed, problem, times, most, describe(stretches))
		}
	})
}

// seeds runs a property on as many seeds as the environment says.
func seeds(rounds int, try func(seed int, r *rand.Rand)) {
	env := func(name string, def int) int {
		n, err := strconv.Atoi(os.Getenv(name))
		if err != nil {
			return def
		}
		return n
	}
	offset := env("PANOPTES_SEED_OFFSET", 0)
	for i := range env("PANOPTES_SEED_ROUNDS", rounds) {
		try(offset+i, rand.New(rand.NewPCG(uint64(offset+i), 7))) //nolint:gosec // a test has to be repeatable
	}
}

// Whatever the times are: the stretches cover them, there aren't too many, and each starts where the one
// before ends.
func TestPropertyStretches(t *testing.T) {
	t.Parallel()
	seeds(5000, func(seed int, r *rand.Rand) {
		first := time.UnixMilli(r.Int64N(4e12) - 1e12).UTC()
		last := first.Add(time.Duration(r.Int64N(1 + int64(time.Minute)<<r.IntN(28))))
		most := 1 + r.IntN(60)
		limits := Stretches(first, last, most)
		ok := len(limits) >= 2 && len(limits) <= most+1 && !limits[0].After(first) && limits[len(limits)-1].After(last) && !limits[len(limits)-2].After(last)
		for j := 1; ok && j < len(limits); j++ {
			ok = limits[j].After(limits[j-1])
		}
		if ok && len(limits) > 2 { // the first one isn't empty either
			ok = limits[1].After(first)
		}
		if !ok {
			t.Fatalf("seed %d: %v to %v, in up to %d: %v", seed, first, last, most, limits)
		}
	})
}
