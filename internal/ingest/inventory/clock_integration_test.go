//go:build integration

package inventory

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// dates plays through what a clock says. A test can't move the database's, so it says what time it would be.
type dates struct {
	*testing.T
	owner *pgxpool.Pool
}

func newDates(t *testing.T, state string) dates {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	c := dates{t, d.Owner(t)}
	must(t, c.owner, `UPDATE clock_state SET trusted = NULL, last = NULL, person = false`)
	if state != "" {
		must(t, c.owner, `UPDATE clock_state SET `+state)
	}
	return c
}

// noon is a day that's so many days after the first of January 2027.
func noon(day int) time.Time { return time.Date(2027, 1, 1+day, 12, 0, 0, 0, time.UTC) }

// runs has Panoptes look at the clock twice on each of these days, and wants the cutoff to be a day each time, or none.
func (c dates) runs(what string, from, to int, cutoff func(day int) (int, bool)) {
	c.Helper()
	for day := from; day <= to; day++ {
		for range 2 {
			must(c.T, c.owner, `SELECT clock_seen($1)`, noon(day))
		}
		var got time.Time
		if err := c.owner.QueryRow(c.Context(), `SELECT trusted_at($1)`, noon(day)).Scan(&got); err != nil {
			c.Fatal(err)
		}
		want, any := cutoff(day)
		at := time.Unix(0, 0)
		if any {
			at = noon(want + 1).Truncate(24 * time.Hour) // all of that day
			if now := noon(day); now.Before(at) {
				at = now
			}
		}
		if !got.Equal(at) {
			c.Fatalf("%s, on day %d (%s): old is judged by %s, want %s", what, day-from, noon(day).Format(time.DateOnly), got.UTC(), at.UTC())
		}
	}
}

func today(day int) (int, bool) { return day, true }
func never(int) (int, bool)     { return 0, false }
func still(at int) func(int) (int, bool) {
	return func(int) (int, bool) { return at, true }
}

const (
	year    = 365
	trusted = `trusted = '2027-01-01', last = '2027-01-01'`
)

func TestIntegrationClockFromDayToDay(t *testing.T) {
	c := newDates(t, "")
	c.runs("a new one", 0, 6, never)
	c.runs("after eight days", 7, 40, today)
	c.runs("after two days without it", 43, 50, today)
}

// Whoever upgrades with a clock that has jumped needs somebody who looks at the date.
func TestIntegrationClockThatIsAheadAlready(t *testing.T) {
	c := newDates(t, `person = true`)
	c.runs("ten years ahead already", 10*year, 10*year+30, never)
	must(t, c.owner, `SELECT clock_right($1)`, noon(10*year+30))
	c.runs("somebody says it's right", 10*year+30, 10*year+40, today)
}

// What there is at the time of the upgrade says whether the clock can have jumped before.
func TestIntegrationClockAtTheUpgrade(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	files, err := fs.Glob(db.Migrations(), "*_ingest_clock_that_jumps.sql") // a train can give it another number
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration is %v, %v", files, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), files[0])
	if err != nil {
		t.Fatal(err)
	}
	first := regexp.MustCompile(`(?s)INSERT INTO clock_state \(person\) (SELECT .*?);`).FindSubmatch(raw)
	if first == nil {
		t.Fatal("the migration doesn't begin with anything")
	}
	person := func(what string, want bool) {
		t.Helper()
		var got bool
		if err := d.Owner(t).QueryRow(t.Context(), string(first[1])).Scan(&got); err != nil || got != want {
			t.Errorf("%s, it takes a person: %t (%v), want %t", what, got, err, want)
		}
	}
	runs := func(from, to int) {
		must(t, d.App, `INSERT INTO collection_runs (org_id, eye_id, snapshot_id, method, target_kind, target, address_space_id, cidr, started_at, completed_at, counted_from, counted_until, complete, received_at, config_version, rows, lists_dropped)
			SELECT 'acme', 'east', 's' || n, 'arp_sweep', 'range', 'office', 'lan', '192.0.2.0/24', at, at, at, at, true, at, 1, 1, false FROM generate_series($1::integer, $2::integer) n, LATERAL (SELECT now() - n * interval '1 day' AS at) x`, from, to)
	}
	person("with nothing there", false)
	seed(t, d.App)
	must(t, d.Owner(t), `UPDATE organizations SET created_at = now() - interval '2 days'`)
	person("two days after it was set up", false)
	must(t, d.Owner(t), `UPDATE organizations SET created_at = now() - interval '2 years'`)
	person("with history, and no eye that says that it was running", true)
	runs(300, 310) // as after a jump, or a restore of an old backup
	person("if it was running long ago", true)
	runs(0, 2) // eyes have reported under the wrong clock already
	person("if it was running for three days after a jump", true)
	runs(3, 9)
	person("if it was running all the time", false)
	must(t, d.Owner(t), `UPDATE organizations SET created_at = now() + interval '1 year'`)
	must(t, d.Owner(t), `DELETE FROM collection_runs`)
	person("if it was set up in the future", true)
}

func TestIntegrationClockAfterAnUpgrade(t *testing.T) {
	c := newDates(t, "")
	c.runs("the first days", 1, 7, never)
	c.runs("after eight", 8, 20, today)
}

// Small jumps add up, whether or not somebody restarts it in between.
func TestIntegrationClockOfManySmallJumps(t *testing.T) {
	c := newDates(t, trusted)
	c.runs("two days are missing", 3, 3, today)
	c.runs("a third one, a week later", 10, 10, still(3))
	c = dates{c.T, c.owner}
	for day := 12; day <= 60; day += 2 { // every other day, for weeks
		must(t, c.owner, `SELECT clock_seen($1)`, noon(day))
	}
	var person bool
	var ahead int
	if err := c.owner.QueryRow(t.Context(), `SELECT person, last - trusted FROM clock_state`).Scan(&person, &ahead); err != nil {
		t.Fatal(err)
	}
	if ahead < 0 || ahead > 16 {
		t.Errorf("on every other day, it's judged by %d days ago", ahead)
	}
}

func TestIntegrationClockWithAFewMissingDays(t *testing.T) {
	c := newDates(t, trusted)
	c.runs("one is missing", 2, 20, today)
	c.runs("and another one", 22, 40, today)
	c.runs("the first is forgotten after a month", 42, 45, today)
}

// A backup from after that knows until when there was no doubt.
func TestIntegrationClockAfterARestore(t *testing.T) {
	c := newDates(t, trusted)
	c.runs("ten years ahead", 10*year, 10*year+30, still(0))
}

func TestIntegrationClockThatJumps(t *testing.T) {
	for _, tt := range []struct {
		name        string
		days, until int
	}{{"a month", 30, 7}, {"a year", year, 1000}, {"ten years", 10 * year, 1000}} {
		t.Run(tt.name, func(t *testing.T) {
			c := newDates(t, trusted)
			c.runs("a jump of "+tt.name, tt.days, tt.days+30, func(day int) (int, bool) {
				if day-tt.days >= tt.until {
					return day, true
				}
				return 0, true
			})
		})
	}
}

func TestIntegrationClockAfterARealPause(t *testing.T) {
	c := newDates(t, trusted)
	c.runs("a pause of 40 days", 41, 47, still(0))
	c.runs("a week later", 48, 60, today)
}

// Whoever only runs it on weekends has history deleted late, but has it deleted.
func TestIntegrationClockOnWeekends(t *testing.T) {
	c := newDates(t, trusted)
	moved := 0
	for week := 1; week <= 12; week++ {
		for _, day := range []int{7 * week, 7*week + 1} {
			must(t, c.owner, `SELECT clock_seen($1)`, noon(day))
			var at time.Time
			if err := c.owner.QueryRow(t.Context(), `SELECT trusted_at($1)`, noon(day)).Scan(&at); err != nil {
				t.Fatal(err)
			}
			if at.Equal(noon(day)) {
				moved++
			}
		}
	}
	if moved < 3 {
		t.Errorf("in twelve weeks, it was right on %d days", moved)
	}
}

func TestIntegrationClockAheadAndBackTwice(t *testing.T) {
	c := newDates(t, trusted)
	c.runs("ahead", year, year+5, still(0))
	c.runs("set right", 6, 6, still(0)) // five days are missing between the first and this one
	c.runs("a week of that", 7, 12, still(0))
	c.runs("no doubt any more", 13, 20, today)
	c.runs("ahead again", 20+year, 20+year+3, still(20))
	c.runs("set right at once", 21, 30, today)

	// Somebody was too slow with a month, so it was trusted. Setting it right looks like a clock that goes back.
	c.runs("a month ahead", 60, 66, still(30))
	c.runs("trusted", 67, 68, today)
	c.runs("back to before that", 39, 60, today) // that's earlier than what was trusted, so nothing more is old
	c.runs("beyond it, and nobody has agreed", 70, 90, still(68))
}

// The application can't write any of it, and only says the right date.
func TestIntegrationWhoSaysThatTheDateIsRight(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	look := func() Clock {
		t.Helper()
		c, err := LookAtClock(t.Context(), d.App)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if c := look(); c.Doubt || !c.Cutoff.Equal(c.Now) {
		t.Errorf("without doubt, it's %+v", c)
	}
	must(t, d.Owner(t), `UPDATE clock_state SET trusted = trusted - 400, last = last - 400`)
	if c := look(); !c.Doubt || !c.Person || c.Days != 0 || !strings.HasSuffix(c.String(), "Somebody has to say that the date in UTC is right") {
		t.Errorf("after 400 days, it's %+v: %s", c, c)
	}
	for _, sql := range []string{`UPDATE clock_state SET trusted = now()`, `UPDATE clock_state SET person = false`, `DELETE FROM clock_state`, `INSERT INTO clock_gaps VALUES (now(), 1)`, `SELECT clock_seen(now() + interval '9 years')`, `SELECT clock_right(current_date)`} {
		if _, err := d.App.Exec(t.Context(), sql); err == nil {
			t.Errorf("the application may do this: %s", sql)
		}
	}
	for _, day := range []struct {
		off  int
		same bool
	}{{-2, false}, {2, false}, {0, true}} { // a day less or more can be today's date somewhere on Earth
		var same bool
		if err := d.App.QueryRow(t.Context(), `SELECT confirm_clock((now() AT TIME ZONE 'UTC')::date + $1::integer)`, day.off).Scan(&same); err != nil || same != day.same {
			t.Errorf("a date %d days off is confirmed: %t (%v)", day.off, same, err)
		}
		if c := look(); c.Doubt == day.same {
			t.Errorf("after that, it's %+v", c)
		}
	}
	must(t, d.Owner(t), `UPDATE clock_state SET trusted = trusted - 30, last = last - 30`)
	if c := look(); !c.Doubt || c.Person || c.Days != 7 || !strings.HasSuffix(c.String(), "Panoptes has to be running on 7 more days") {
		t.Errorf("after 30 days, it's %+v: %s", c, c)
	}
}

// While there's doubt, no partition goes that wasn't too old before, and no clean-up goes by what the program thinks the time is.
func TestIntegrationAClockThatJumpsKeepsHistory(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	owner, now := d.Owner(t), time.Now().UTC()
	month := func(ago int) string {
		at := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, -ago, 0)
		name := "events_p" + at.Format("200601")
		must(t, owner, fmt.Sprintf(`CREATE TABLE %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')`, name, at.Format(time.RFC3339), at.AddDate(0, 1, 0).Format(time.RFC3339)))
		return name
	}
	// The clock is a year ahead, so everything is a year older than it was.
	wanted, over := month(12+14), month(12+27)
	must(t, d.App, `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', '192.0.2.10', $1, '00:00:5e:00:53:01')`, now.AddDate(0, 0, -365-5))
	must(t, owner, `UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 365, last = (now() AT TIME ZONE 'UTC')::date - 365`)
	look := func(what string, kept bool) {
		t.Helper()
		if err := MaintainPartitions(t.Context(), d.App, Retention{}); err != nil {
			t.Fatal(err)
		}
		got := partitions(t, owner, "events")
		if _, ok := got[wanted]; ok != kept {
			t.Errorf("%s, last year's events are there: %t, want %t", what, ok, kept)
		}
		if n := partitions(t, owner, "sightings")["sightings_default"]; (n == 1) != kept {
			t.Errorf("%s, %d sightings of last year are there", what, n)
		}
		if _, ok := got[over]; ok {
			t.Errorf("%s, events are there that were too old before", what)
		}
	}
	look("after the jump", true)
	must(t, owner, `UPDATE clock_state SET watched = 300, last = last - 1`) // it goes on and on
	look("after months", true)
	if at, err := Trusted(t.Context(), d.App, now.AddDate(9, 0, 0)); err != nil || now.Sub(at) < 363*24*time.Hour {
		t.Errorf("with a program that's ahead too, old is judged by %s (%v)", at, err)
	}
	must(t, d.App, `SELECT confirm_clock((now() AT TIME ZONE 'UTC')::date)`)
	look("once somebody has said that the date is right", false)

	// The database is right, and only the program is ahead, or behind.
	if at, err := Trusted(t.Context(), d.App, now.AddDate(1, 0, 0)); err != nil || at.Sub(now).Abs() > time.Hour {
		t.Errorf("with a program that's a year ahead, old is judged by %s (%v)", at, err)
	}
	if at, err := Trusted(t.Context(), d.App, now.AddDate(-1, 0, 0)); err != nil || !at.Equal(now.AddDate(-1, 0, 0)) {
		t.Errorf("with a program that's a year behind, old is judged by %s (%v)", at, err)
	}
}

// Whatever a clock does, and however often Panoptes is restarted in between: the last day without doubt never moves on by more than two missing days
// within thirty without somebody noticing, and nobody ends a doubt before eight days or for more than sixty missing ones. A day before it takes a person.
func TestIntegrationAClockThatWandersAround(t *testing.T) {
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			c := newDates(t, trusted)
			r := rand.New(rand.NewPCG(seed, 7))
			type state struct {
				Trusted, Last    time.Time
				Watched, Skipped int
				Person           bool
			}
			read := func() (s state) {
				t.Helper()
				if err := c.owner.QueryRow(t.Context(), `SELECT trusted::timestamp AT TIME ZONE 'UTC', last::timestamp AT TIME ZONE 'UTC', coalesce(watched, 0), skipped, person FROM clock_state`).Scan(&s.Trusted, &s.Last, &s.Watched, &s.Skipped, &s.Person); err != nil {
					t.Fatal(err)
				}
				return s
			}
			// Midnights on both sides, so this is exact.
			number := func(at time.Time) int { return int(at.Sub(noon(0).Truncate(24*time.Hour)) / (24 * time.Hour)) }
			// missed are the days that went by without anybody noticing, by the day on which that was.
			missed := map[int]int{}
			day := 0
			var path []int
			for range 250 {
				switch n := r.IntN(20); {
				case n < 12:
					day++
				case n < 15:
					day += 1 + r.IntN(3)
				case n < 16:
					day += r.IntN(90)
				case n < 18:
					day = number(read().Trusted) - 1 + r.IntN(3) // set right, or nearly
				case n < 19:
					day -= r.IntN(40)
				} // and otherwise, it's the same day
				day = max(day, -300)
				path = append(path, day)
				before := read()
				must(t, c.owner, `SELECT clock_seen($1)`, noon(day))
				after := read()
				bad := func(why string) {
					t.Helper()
					t.Fatalf("%s: %+v became %+v on day %d, after %v", why, before, after, day, path[max(0, len(path)-12):])
				}
				if after.Trusted.Before(before.Trusted) {
					bad("the last day without doubt went back by itself")
				}
				moved := number(after.Trusted) - number(before.Trusted)
				switch {
				case moved == 0:
				case before.Watched >= 7 && number(after.Trusted) == day && day > number(before.Last): // the eighth day
					if gap := day - number(before.Last) - 1; before.Person || before.Skipped+gap > 60 {
						bad("nobody has said that the date is right")
					}
					missed = map[int]int{} // that was noticed
				default:
					at := number(after.Trusted)
					missed[at] += moved - 1
					sum := 0
					for d, n := range missed {
						if d > at-30 && d <= at {
							sum += n
						}
					}
					if sum > 2 {
						bad(fmt.Sprintf("%d days are missing within thirty, and nobody has noticed", sum))
					}
				}
				if day < number(after.Trusted)-1 && !after.Person {
					bad("it's before the last day without doubt, and nobody is asked")
				}
			}
		})
	}
}

// It goes ahead, back to just before the last day without doubt, and ahead again. Each time, two days would be gone.
// Only the first two are. Day 4 comes right after day 3, so that one can be trusted.
func TestIntegrationAClockThatRocks(t *testing.T) {
	c := newDates(t, trusted)
	for _, day := range []int{3, 7, 2, 5, 9, 4, 7, 11, 6, 9} {
		must(t, c.owner, `SELECT clock_seen($1)`, noon(day))
	}
	var got time.Time
	if err := c.owner.QueryRow(t.Context(), `SELECT trusted::timestamp AT TIME ZONE 'UTC' FROM clock_state`).Scan(&got); err != nil || !got.Equal(noon(4).Truncate(24*time.Hour)) {
		t.Errorf("the last day without doubt is %s (%v), want January 5", got, err)
	}
}

// Whoever wrote times while the clock was ahead has to hear that it went back. A clock that only goes on, or stands still, isn't that.
func TestIntegrationTheClockWentBack(t *testing.T) {
	c := newDates(t, trusted)
	for _, step := range []struct {
		what string
		day  int
		want int
	}{
		{"an ordinary day", 1, 0}, {"the same day", 1, 0}, {"a year ahead", 366, 0}, {"the day after", 367, 0}, {"right again", 2, 1}, {"and on", 3, 1},
		{"a day back, which is less than a day", 2, 1}, {"five days ahead", 8, 1}, {"right again, the second time", 3, 2}, {"a month without Panoptes", 33, 2},
	} {
		must(t, c.owner, `SELECT clock_seen($1)`, noon(step.day))
		var got int
		if err := c.owner.QueryRow(t.Context(), `SELECT went_back FROM clock_state`).Scan(&got); err != nil || got != step.want {
			t.Errorf("%s: it went back %d times, %v, want %d", step.what, got, err, step.want)
		}
	}
}
