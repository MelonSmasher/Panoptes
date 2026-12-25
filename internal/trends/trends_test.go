package trends

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/query"
)

// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=100000 go test -run TestProperty ./internal/trends
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

// property runs a test with many seeds, and says which one failed.
func property(t *testing.T, rounds int, test func(*testing.T, *rand.Rand)) {
	t.Helper()
	env := func(name string, def int) int {
		s := os.Getenv(name)
		if s == "" {
			return def
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return n
	}
	offset := env(seedOffset, 0)
	for i := range env(seedRounds, rounds) {
		seed := offset + i
		test(t, rand.New(rand.NewPCG(uint64(seed), 0))) //nolint:gosec // a test has to be repeatable
		if t.Failed() {
			t.Fatalf("to see this again: %s=%d %s=1", seedOffset, seed, seedRounds)
		}
	}
}

func pick[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

func mustDay(s string) Day {
	d, err := ParseDay(s)
	if err != nil {
		panic(err)
	}
	return d
}

func TestDays(t *testing.T) {
	t.Parallel()
	for moment, want := range map[string]string{
		"2026-12-22T00:00:00Z": "2026-12-22", "2026-12-22T23:59:59.999Z": "2026-12-22", "2026-12-22T23:30:00-05:00": "2026-12-23", "1970-01-01T00:00:00Z": "1970-01-01",
	} {
		at, err := time.Parse(time.RFC3339, moment)
		if err != nil {
			t.Fatal(err)
		}
		if got := DayOf(at).String(); got != want {
			t.Errorf("%s is on %s, want %s", moment, got, want)
		}
	}
	if d := mustDay("2028-02-28"); (d+1).String() != "2028-02-29" || (d+2).String() != "2028-03-01" || d.Start().Location() != time.UTC {
		t.Errorf("after %s come %s and %s", d, d+1, d+2)
	}
	for _, s := range []string{"", "2026-13-01", "2026-02-30", "22.12.2026", "2026-12-22T00:00:00Z", "1969-12-31"} {
		if d, err := ParseDay(s); err == nil {
			t.Errorf("%q is taken for %s", s, d)
		}
	}
}

func TestDue(t *testing.T) {
	t.Parallel()
	day := mustDay("2026-12-22")
	at := func(d time.Duration) *time.Time { m := day.Start().Add(d); return &m }
	c := &Counter{}
	for _, tt := range []struct {
		what string
		w    what
		now  time.Duration
		want []Day
	}{
		{"the first time", what{}, 12 * time.Hour, []Day{day}},
		{"right after", what{Today: at(12 * time.Hour)}, 12*time.Hour + time.Minute, nil},
		{"an hour later", what{Today: at(12 * time.Hour)}, 13 * time.Hour, []Day{day}},
		{"right after midnight", what{Yesterday: true, Heard: true}, time.Minute, []Day{day}},
		{"when yesterday has settled", what{Today: at(time.Minute), Yesterday: true, Heard: true}, settle, []Day{day - 1}},
		{"while an eye is behind", what{Today: at(time.Minute), Yesterday: true}, settle, nil},
		{"both", what{Yesterday: true, Heard: true}, 90 * time.Minute, []Day{day - 1, day}},
		{"when the clock was ahead", what{Today: at(20 * time.Hour)}, 12 * time.Hour, []Day{day}},
		{"when the clock was ahead by a moment", what{Today: at(12*time.Hour + time.Second)}, 12 * time.Hour, nil},
		{"when it's too late for yesterday", what{Yesterday: true, Heard: true}, late, []Day{day}},
	} {
		if got := c.due(tt.w, day.Start().Add(tt.now)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v is due, want %v", tt.what, got, tt.want)
		}
	}
}

// Whatever a device says it is, each series has a query for it that can be read, and that's about
// the days it's supposed to be about.
func TestPropertyQueriesParse(t *testing.T) {
	t.Parallel()
	property(t, 2000, func(t *testing.T, r *rand.Rand) {
		var value string
		for range 1 + r.IntN(6) {
			value += pick(r, "a", "Example", " ", `"`, `\`, "-", ":", ",", "(", ")", "OR", ">", "é", "🦀", "/", "*", "1", ".", "\t", "=")
		}
		from := mustDay("2026-01-01") + Day(r.IntN(400)) //nolint:gosec // it's small
		until := from + Day(r.IntN(400))                 //nolint:gosec // it's small
		check := func(what, q string) {
			if q == "" {
				return
			}
			p := query.Parse(q, query.Options{Phase: indexer.Phase, WindowDays: 30})
			if err := p.Err(); err != nil {
				t.Errorf("%s: %s: %v", what, q, err)
				return
			}
			// The default window would leave out devices that the numbers have.
			if len(p.Alternatives) != 1 || p.Normalized != query.Parse(q, query.Options{Phase: indexer.Phase}).Normalized {
				t.Errorf("%s: %s means %s", what, q, p.Normalized)
			}
		}
		for _, s := range BuiltIn() {
			v := value
			if s.Few != nil {
				v = pick(r, s.Few...)
			}
			if s.ID == "type" {
				v = pick(r, classify.Types()...)
			}
			if s.ID == "port" {
				v = fmt.Sprintf("%d/%s", 1+r.IntN(65535), pick(r, "tcp", "udp"))
			}
			if q := s.Find(v, from, until); q == "" && s.ID != "vendor" && s.ID != "product" && s.ID != "site" && v != "baseline" {
				t.Errorf("%s has no query for %q", s.ID, v)
			}
			check(s.ID+", for anything at all", s.Find(value, from, until))
			check(s.ID+", what's new of anything at all", s.FindNew(value, from, until))
			check(s.ID, s.Find(v, from, until))
			check(s.ID+", what's new", s.FindNew(v, from, until))
		}
		check("new", NewBetween(from, until))
		check("gone", GoneBetween(from, until))
	})
}

func TestTop(t *testing.T) {
	t.Parallel()
	days := []Counted{
		{counts: map[string]int64{"a": 5, "b": 1, "c": 3}}, {}, {counts: map[string]int64{"b": 9, "c": 3, "": 1}, cut: true},
	}
	if got := Top(nil, days, 3); !slices.Equal(got, []string{"b", "c", "a"}) {
		t.Errorf("the top three are %q", got)
	}
	if got := Top([]string{"x", "a"}, days, 1); !slices.Equal(got, []string{"x", "a"}) {
		t.Errorf("a series with few values has %q", got)
	}
	for _, tt := range []struct {
		day   int
		value string
		want  int64
		known bool
	}{{0, "a", 5, true}, {0, "x", 0, true}, {1, "a", 0, false}, {2, "", 1, true}, {2, "a", 0, false}} {
		if n, ok := days[tt.day].Devices(tt.value); n != tt.want || ok != tt.known {
			t.Errorf("on day %d, %q has %d devices, known: %v", tt.day, tt.value, n, ok)
		}
	}
}

func TestFold(t *testing.T) {
	t.Parallel()
	before := []Counted{{Day: 1, counts: map[string]int64{"NGINX": 5, "nginx": 2, "lighttpd": 1}}, {Day: 2}}
	after := []Counted{{Day: 9, counts: map[string]int64{"nginx": 7, "Lighttpd": 0}}, {Day: 8, counts: map[string]int64{"Nginx": 100}, cut: true}}
	name := Fold(before, after)
	for _, tt := range []struct {
		day   *Counted
		value string
		want  int64
		known bool
	}{{&before[0], "nginx", 7, true}, {&before[0], "Lighttpd", 1, true}, {&before[1], "nginx", 0, false}, {&after[0], "nginx", 7, true}, {&after[1], "nginx", 100, true}, {&after[1], "Lighttpd", 0, false}} {
		if n, ok := tt.day.Devices(tt.value); n != tt.want || ok != tt.known {
			t.Errorf("day %d has %d devices with %s, known: %v; want %d and %v", tt.day.Day, n, tt.value, ok, tt.want, tt.known)
		}
	}
	if name("NGINX") != "nginx" || name("LIGHTTPD") != "Lighttpd" || name("Other") != "Other" {
		t.Errorf("they're called %s, %s and %s", name("NGINX"), name("LIGHTTPD"), name("Other"))
	}
}

func TestFilters(t *testing.T) {
	t.Parallel()
	list, err := Filters([]string{"vendor", "title", "port"})
	if err != nil || len(list) != 3 || list[1].Field.Name != "http.title" {
		t.Errorf("got %v, %v", list, err)
	}
	for what, names := range map[string][]string{
		"no such filter": {"x"}, "one without values": {"net"}, "a time": {"last_seen"}, "one with a size": {"port:5"}, "one twice": {"port", "port"},
		"too many": {"vendor", "port", "site", "tag", "product", "version"}, "an empty one": {""},
	} {
		if _, err := Filters(names); err == nil {
			t.Errorf("%s is accepted", what)
		}
	}
}

func TestSeriesAreComplete(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, s := range BuiltIn() {
		if s.ID == "" || s.Name == "" || seen[s.ID] || s.find == nil || Lookup(s.ID) == nil {
			t.Errorf("%+v isn't complete, or there are two", s)
		}
		seen[s.ID] = true
	}
	if Lookup("x") != nil {
		t.Error("there's a series called x")
	}
}

// Numbers are counted again for as long as evidence can arrive. By then, what they're made of still
// has to be there.
func TestLookBack(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	if (lookBack+goneAfter+1)*day > inventory.EvidenceKept {
		t.Errorf("it needs %d days of device_days, and ingest keeps them for %s", lookBack+goneAfter+1, inventory.EvidenceKept)
	}
	if (lookBack+1)*day > inventory.MissedKept {
		t.Errorf("it needs %d days of outages, and the notifier keeps them for %s", lookBack+1, inventory.MissedKept)
	}
}
