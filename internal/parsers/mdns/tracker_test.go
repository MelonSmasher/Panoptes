package mdns_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

var t0 = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

// link drives a tracker the way an eye does, and writes down what it's told to do.
type link struct {
	*mdns.Tracker
	out strings.Builder
}

func newLink() *link { return &link{Tracker: mdns.NewTracker()} }

func seconds(t time.Time) string { return fmt.Sprintf("%g", t.Sub(t0).Seconds()) }

func (l *link) write(now time.Time, due mdns.Due) {
	if len(due.Ask) > 0 {
		fmt.Fprintf(&l.out, "%s: ask %s\n", seconds(now), questionsText(due.Ask))
	}
	for _, e := range due.Unanswered {
		u := e.GetMdns().GetUnanswered()
		var asked []string
		for _, at := range u.GetQueriedAt() {
			asked = append(asked, seconds(at.AsTime()))
		}
		fmt.Fprintf(&l.out, "%s: unanswered %s %s, ran out at %s, heard at %s with TTL %d, asked at %s\n",
			seconds(now), u.GetName(), typeName(u.GetType()), seconds(e.GetObservedAt().AsTime()),
			seconds(u.GetLastHeardAt().AsTime()), u.GetTtlSeconds(), strings.Join(asked, " "))
	}
}

// until calls Advance whenever something is due, up to a time in seconds.
func (l *link) until(at float64) time.Time {
	end := t0.Add(time.Duration(at * float64(time.Second)))
	for next, ok := l.Next(); ok && !next.After(end); next, ok = l.Next() {
		l.write(next, l.Advance(next))
	}
	return end
}

func (l *link) hears(at float64, records ...*envelopev1.MdnsRecord) {
	l.Heard(l.until(at), says(records...))
}

func (l *link) check(t *testing.T, want string) {
	t.Helper()
	if diff := cmp.Diff(strings.TrimSpace(want), strings.TrimSpace(l.out.String())); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// empty checks that nothing is left behind.
func (l *link) empty(t *testing.T) {
	t.Helper()
	if cost, entries := l.Size(); cost != 0 || entries != 0 {
		t.Errorf("the tracker still has %d entries that cost %d", entries, cost)
	}
	if next, ok := l.Next(); ok {
		t.Errorf("something is due at %v", next)
	}
}

func TestSilenceEndsARecord(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 120))
	l.until(1000)
	l.check(t, `
96: ask Front\ Desk._ipp._tcp.local. SRV
102: ask Front\ Desk._ipp._tcp.local. SRV
108: ask Front\ Desk._ipp._tcp.local. SRV
114: ask Front\ Desk._ipp._tcp.local. SRV
120: unanswered Front\ Desk._ipp._tcp.local. SRV, ran out at 120, heard at 0 with TTL 120, asked at 96 102 108 114`)
	l.empty(t)
}

func TestAnAnswerStartsAgain(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 120))
	l.hears(102.5, srv(frontDesk, printer1, 631, 100))
	l.until(182.5)
	l.check(t, `
96: ask Front\ Desk._ipp._tcp.local. SRV
102: ask Front\ Desk._ipp._tcp.local. SRV
182.5: ask Front\ Desk._ipp._tcp.local. SRV`)
}

func TestGoodbyeEndsTheService(t *testing.T) {
	t.Parallel()
	for name, bye := range map[string]*envelopev1.MdnsRecord{
		"for the PTR record": ptr(ipp, frontDesk, 0),
		"for the SRV record": srv(frontDesk, printer1, 631, 0),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLink()
			l.hears(0, ptr(ipp, frontDesk, 4500), srv(frontDesk, printer1, 631, 120), txt(frontDesk, 4500), addr(printer1, "192.0.2.30", 120))
			if got := len(l.Instances()); got != 1 {
				t.Fatalf("%d instances", got)
			}
			l.hears(10, bye)
			if got := l.Instances(); len(got) != 0 {
				t.Errorf("still there: %v", got[0])
			}
			l.until(10_000) // nobody asks for the address of a host with no services
			l.check(t, "")
			l.empty(t)
		})
	}
}

func TestGoodbyeForAnotherInstanceChangesNothing(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 120))
	l.hears(1, ptr(ipp, `Back\ Office._ipp._tcp.local.`, 0), ptr("_color._sub._ipp._tcp.local.", frontDesk, 0))
	l.until(96)
	l.check(t, `96: ask Front\ Desk._ipp._tcp.local. SRV`)
}

func TestQueriesAreIgnored(t *testing.T) {
	t.Parallel()
	l := newLink()
	known := says(ptr(ipp, frontDesk, 4500))
	known.Response = false
	l.Heard(t0, known)
	l.empty(t)

	// Another host's question with a known answer doesn't refresh or end anything.
	l.hears(0, srv(frontDesk, printer1, 631, 120))
	other := says(srv(frontDesk, printer1, 631, 120), srv(frontDesk, printer1, 631, 0))
	other.Response = false
	l.Heard(l.until(50), other)
	l.until(96)
	l.check(t, `96: ask Front\ Desk._ipp._tcp.local. SRV`)
}

// An address matters only while an SRV record names its host.
func TestAddresses(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, addr(printer1, "192.0.2.30", 120), addr("laptop-7.local.", "192.0.2.10", 120))
	l.hears(100, srv(frontDesk, printer1, 631, 4500))
	l.until(3000)
	// The first mark had passed before anyone named the host. Three aren't enough.
	l.check(t, `
102: ask printer-1.local. A
108: ask printer-1.local. A
114: ask printer-1.local. A`)
	if i := l.Instances(); len(i) != 1 || len(i[0].Addrs) != 0 {
		t.Errorf("instances %v", i)
	}

	l = newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 4500), addr("Printer-1.local.", "192.0.2.30", 100), addr(printer1, "2001:db8::30", 100))
	l.until(1000)
	l.check(t, `
80: ask Printer-1.local. A, printer-1.local. AAAA
85: ask Printer-1.local. A, printer-1.local. AAAA
90: ask Printer-1.local. A, printer-1.local. AAAA
95: ask Printer-1.local. A, printer-1.local. AAAA
100: unanswered Printer-1.local. A, ran out at 100, heard at 0 with TTL 100, asked at 80 85 90 95
100: unanswered printer-1.local. AAAA, ran out at 100, heard at 0 with TTL 100, asked at 80 85 90 95`)
}

// One question asks for every instance of a type, and the event can't say which one is gone.
// So it's only sent when none is left.
func TestSharedNames(t *testing.T) {
	t.Parallel()
	const office = `Back\ Office._ipp._tcp.local.`
	l := newLink()
	l.hears(0, ptr(ipp, frontDesk, 100), ptr(ipp, office, 100))
	l.hears(81, ptr(ipp, office, 100))
	l.until(1000)
	l.check(t, `
80: ask _ipp._tcp.local. PTR
85: ask _ipp._tcp.local. PTR
90: ask _ipp._tcp.local. PTR
95: ask _ipp._tcp.local. PTR
161: ask _ipp._tcp.local. PTR
166: ask _ipp._tcp.local. PTR
171: ask _ipp._tcp.local. PTR
176: ask _ipp._tcp.local. PTR
181: unanswered _ipp._tcp.local. PTR, ran out at 181, heard at 81 with TTL 100, asked at 161 166 171 176`)
	l.empty(t)
}

// A record with the cache-flush bit replaces the others, except for those that came just
// before it.
func TestReplacedRecords(t *testing.T) {
	t.Parallel()
	port := func(l *link) uint32 {
		t.Helper()
		i := l.Instances()
		if len(i) != 1 {
			t.Fatalf("%d instances", len(i))
		}
		return i[0].SRV.GetPort()
	}
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 120), addr(printer1, "192.0.2.30", 120))
	l.hears(0.5, addr(printer1, "192.0.2.31", 120)) // the rest of the announcement
	l.hears(10, srv(frontDesk, printer1, 632, 120))
	if got := port(l); got != 632 {
		t.Errorf("port %d", got)
	}
	if got := fmt.Sprint(l.Instances()[0].Addrs); got != "[192.0.2.30 192.0.2.31]" {
		t.Errorf("addresses %s", got)
	}
	l.hears(11, addr(printer1, "192.0.2.32", 120))
	if got := fmt.Sprint(l.Instances()[0].Addrs); got != "[192.0.2.32]" {
		t.Errorf("addresses %s", got)
	}
	l.until(97)
	l.check(t, "") // the replaced records are never asked for
}

// If the driver was away for some of the marks, the silence proves nothing.
func TestLateDriver(t *testing.T) {
	t.Parallel()
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	for name, calls := range map[string][]float64{
		"the whole time":  {500},
		"for three marks": {113, 114, 120, 500},
		"at the end":      {96, 102, 108, 500},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newLink()
			l.Heard(t0, says(srv(frontDesk, printer1, 631, 120)))
			for _, c := range calls {
				if due := l.Advance(at(c)); len(due.Unanswered) != 0 {
					t.Errorf("at %g: %v", c, due.Unanswered)
				}
			}
			l.empty(t)
		})
	}
}

// Answers take time, even when the TTL is over.
func TestShortTTL(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 1))
	l.hears(1.5, srv(frontDesk, printer1, 631, 2))
	l.until(100)
	l.check(t, `
0.8: ask Front\ Desk._ipp._tcp.local. SRV
0.85: ask Front\ Desk._ipp._tcp.local. SRV
0.9: ask Front\ Desk._ipp._tcp.local. SRV
0.95: ask Front\ Desk._ipp._tcp.local. SRV
3.1: ask Front\ Desk._ipp._tcp.local. SRV
3.2: ask Front\ Desk._ipp._tcp.local. SRV
3.3: ask Front\ Desk._ipp._tcp.local. SRV
3.4: ask Front\ Desk._ipp._tcp.local. SRV
4.4: unanswered Front\ Desk._ipp._tcp.local. SRV, ran out at 3.5, heard at 1.5 with TTL 2, asked at 3.1 3.2 3.3 3.4`)
	l.empty(t)
}

// Nobody is believed for a century.
func TestLongTTL(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, srv(frontDesk, printer1, 631, 1<<32-1))
	l.until(86_400)
	l.check(t, `
69120: ask Front\ Desk._ipp._tcp.local. SRV
73440: ask Front\ Desk._ipp._tcp.local. SRV
77760: ask Front\ Desk._ipp._tcp.local. SRV
82080: ask Front\ Desk._ipp._tcp.local. SRV
86400: unanswered Front\ Desk._ipp._tcp.local. SRV, ran out at 86400, heard at 0 with TTL 86400, asked at 69120 73440 77760 82080`)
	l.empty(t)
}

func TestTimeNeverRunsBackwards(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(100, srv(frontDesk, printer1, 631, 120))
	l.Heard(t0, says(srv(`Web._http._tcp.local.`, printer1, 80, 120))) // counts as heard at 100
	l.Advance(t0)
	if next, _ := l.Next(); seconds(next) != "196" {
		t.Errorf("next at %s", seconds(next))
	}
}

func TestTrackerIsBounded(t *testing.T) {
	t.Parallel()
	const limit = 64 << 10
	l := &link{Tracker: mdns.NewSmallTracker(limit)}
	l.hears(0, srv(frontDesk, printer1, 631, 120))
	for i := range 1000 {
		l.hears(1, srv(fmt.Sprintf("s%d._x._tcp.local.", i), printer1, 80, 120))
		if cost, _ := l.Size(); cost > limit {
			t.Fatalf("%d bytes after %d records", cost, i)
		}
	}
	if l.Refused() == 0 {
		t.Error("nothing was refused")
	}
	// What's known already is still followed.
	l.hears(50, srv(frontDesk, printer1, 631, 120))
	l.until(146)
	if !strings.HasSuffix(l.out.String(), "146: ask "+frontDesk+" SRV\n") {
		t.Errorf("the first service was forgotten:\n%s", l.out.String())
	}

	l = newLink()
	for i := range 200 {
		l.hears(0, addr(printer1, fmt.Sprintf("2001:db8::%x", i+1), 120))
	}
	if l.Refused() != 200-64 {
		t.Errorf("%d addresses refused", l.Refused())
	}
}

func TestInstancesOfATracker(t *testing.T) {
	t.Parallel()
	l := newLink()
	l.hears(0, ptr(ipp, frontDesk, 4500))
	l.hears(5, txt(frontDesk, 4500, "a=1"), addr(printer1, "192.0.2.30", 120))
	if got, want := questionsText(l.Instances()[0].Missing()), frontDesk+" SRV"; got != want {
		t.Errorf("missing %q, want %q", got, want)
	}
	l.hears(6, srv(frontDesk, printer1, 631, 120))
	i := l.Instances()
	if len(i) != 1 || len(i[0].Missing()) != 0 || !slices.Equal(strings.Split(i[0].Banner(), "\n"),
		[]string{"Front Desk", "Service: _ipp._tcp", "Host: printer-1.local", "Port: 631", "a=1"}) {
		t.Errorf("got %v", i)
	}
}

// A reflector sends what all the hosts of other networks say. There's room for a large one.
func TestAReflectorsServicesAreFollowed(t *testing.T) {
	t.Parallel()
	l := newLink()
	for i := range 2000 {
		name, host := fmt.Sprintf("Printer on floor %d._ipp._tcp.local.", i), fmt.Sprintf("printer-%d.local.", i)
		l.HeardFrom(t0, "reflector", says(ptr(ipp, name, 4500), srv(name, host, 631, 120), txt(name, 4500, "ty=Some printer", "note=Somewhere", "pdl=application/pdf"), addr(host, fmt.Sprintf("192.0.2.%d", i%254+1), 120)))
	}
	if l.Refused() > 0 {
		t.Errorf("%d records aren't tracked", l.Refused())
	}
	if got := len(l.Instances()); got != 2000 {
		t.Errorf("%d services are", got)
	}
}

// One sender gets a part of the room, however often it says something and however short its records
// last. Everybody else's services are still followed.
func TestOneSenderDoesNotTakeAllTheRoom(t *testing.T) {
	t.Parallel()
	const limit = 4 << 20
	l := &link{Tracker: mdns.NewSmallTracker(limit)}
	web := func(i int, ttl uint32) *envelopev1.MdnsMessage {
		return says(srv(fmt.Sprintf("s%d._x._tcp.local.", i), printer1, 80, ttl))
	}
	for i := range 2000 {
		l.HeardFrom(t0, "loud", web(i, 120))
	}
	if l.Refused() == 0 || l.RefusedOf() != "loud" {
		t.Errorf("%d records weren't tracked, the last one of %q", l.Refused(), l.RefusedOf())
	}
	cost, _ := l.Size()
	if cost > limit/4 || cost < limit/5 {
		t.Errorf("it takes %d of %d bytes", cost, limit)
	}
	l.HeardFrom(t0, "printer", says(srv(frontDesk, printer1, 631, 120)))
	if after, _ := l.Size(); after <= cost {
		t.Error("there was no room for anybody else")
	}
	// The same ones, but they have to be asked for all the time now. That's for a few.
	for i := range 2000 {
		l.HeardFrom(t0, "loud", web(i, 1))
	}
	asked := 0
	for next, ok := l.Next(); ok && next.Before(t0.Add(time.Second)); next, ok = l.Next() {
		asked += len(l.Advance(next).Ask)
	}
	if asked == 0 || asked > 150 {
		t.Errorf("%d questions within a second", asked)
	}
	l.until(1000)
	if !strings.Contains(l.out.String(), "120: unanswered "+frontDesk) {
		t.Errorf("nobody noticed that the printer has gone:\n%s", l.out.String())
	}
	l.empty(t)
}
