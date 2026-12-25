package mdns_test

import (
	"cmp"
	"fmt"
	"iter"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gocmp "github.com/google/go-cmp/cmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/mdns"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=500000 go test -run TestProperty ./internal/parsers/mdns
//
// A failure prints its seed and the messages.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	return func(yield func(uint64) bool) {
		for i := range rounds {
			if !yield(first + i) {
				return
			}
		}
	}
}

// spoken is a message, and when it's heard.
type spoken struct {
	at time.Time
	m  *envelopev1.MdnsMessage
}

func conversationText(all []spoken) string {
	var b strings.Builder
	for _, s := range all {
		fmt.Fprintf(&b, "%v: %s", s.at.Sub(t0), messageText(s.m))
	}
	return b.String()
}

// conversation makes up messages about a few services on a few hosts. Their times are odd
// numbers of nanoseconds, so nothing ever falls on the same moment by accident.
func conversation(r *rand.Rand) []spoken {
	types := []string{ipp, "_http._tcp.local."}
	hosts := []string{printer1, "nas-1.local.", "Printer-1.local."}
	ttls := []uint32{0, 0, 1, 2, 10, 120, 120, 120, 4500}
	addresses := []string{"192.0.2.30", "192.0.2.31", "2001:db8::30"}
	at := t0
	var all []spoken
	for range 1 + r.IntN(12) {
		// Bursts, answers to a question, and long silences.
		pause := []time.Duration{100 * time.Millisecond, 2 * time.Second, 30 * time.Second, 150 * time.Second, 2 * time.Hour}[r.IntN(5)]
		at = at.Add(time.Duration(r.Int64N(int64(pause)))*2 + 1)
		m := &envelopev1.MdnsMessage{Response: r.IntN(8) > 0}
		used := map[string]bool{}
		for range 1 + r.IntN(6) {
			service := types[r.IntN(len(types))]
			instance := []string{"A.", "B."}[r.IntN(2)] + service
			host := hosts[r.IntN(len(hosts))]
			ttl := ttls[r.IntN(len(ttls))]
			var rec *envelopev1.MdnsRecord
			switch r.IntN(5) {
			case 0:
				rec = ptr(service, instance, ttl)
			case 1:
				rec = srv(instance, host, uint32(80+r.IntN(2)), ttl)
			case 2:
				rec = txt(instance, ttl, fmt.Sprintf("v=%d", r.IntN(2)))
			default:
				rec = addr(host, addresses[r.IntN(len(addresses))], ttl)
			}
			// One message never says two things about one record, or gives a service two places.
			id := idOf(rec)
			if rec.GetType() == typeSRV || rec.GetType() == typeTXT {
				id.data = ""
			}
			if key := fmt.Sprint(id); used[key] {
				continue
			} else {
				used[key] = true
			}
			rec.CacheFlush = r.IntN(4) > 0
			m.Records = append(m.Records, rec)
		}
		all = append(all, spoken{at, m})
	}
	return all
}

// recordID tells records apart: a set's name and type, and the data.
type recordID struct{ name, typ, data string }

func (id recordID) set() string { return id.name + " " + id.typ }

func idOf(r *envelopev1.MdnsRecord) recordID {
	c := &envelopev1.MdnsRecord{Name: ".", Type: r.GetType(), Data: r.GetData()}
	return recordID{strings.ToLower(r.GetName()), typeName(r.GetType()), strings.ToLower(recordText(c))}
}

// life is the time from when a record was heard until it was heard again, or ended.
type life struct {
	id     recordID
	record *envelopev1.MdnsRecord
	heard  time.Time
	ttl    time.Duration
	asked  []time.Time
	// The next message that says something about it, if it came in time.
	touched time.Time
	// When it's over, for one reason or the other.
	end time.Time
}

func (l *life) ranOut() time.Time { return l.heard.Add(l.ttl) }

func (l *life) aliveAt(t time.Time) bool { return !t.Before(l.heard) && t.Before(l.end) }

// marksBefore are the times to ask for the record again, up to a time, if ok says so.
func (l *life) marksBefore(end time.Time, ok func(time.Time) bool) []time.Time {
	var marks []time.Time
	for _, percent := range []time.Duration{80, 85, 90, 95} {
		if at := l.heard.Add(l.ttl / 100 * percent); at.Before(end) && (ok(at) || len(marks) > 0) {
			marks = append(marks, at)
		}
	}
	return marks
}

// lives works out from the whole conversation what a tracker should have done, straight from
// the rules and without following along.
func lives(all []spoken) []*life {
	var lives []*life
	never := all[len(all)-1].at.Add(1000 * time.Hour)
	for i, s := range all {
		if !s.m.GetResponse() {
			continue
		}
		for _, rec := range s.m.GetRecords() {
			if rec.GetTtlSeconds() == 0 {
				continue
			}
			l := &life{id: idOf(rec), record: rec, heard: s.at, ttl: time.Duration(rec.GetTtlSeconds()) * time.Second, touched: never}
			for _, later := range all[i+1:] {
				if touches(later, l) {
					l.touched = later.at
					break
				}
			}
			lives = append(lives, l)
		}
	}
	finish := func(l *life, ok func(time.Time) bool) {
		l.asked = l.marksBefore(l.touched, ok)
		l.end = l.ranOut()
		if n := len(l.asked); n > 0 && l.asked[n-1].Add(time.Second).After(l.end) {
			l.end = l.asked[n-1].Add(time.Second)
		}
		if l.touched.Before(l.end) {
			l.end = l.touched
		}
	}
	always := func(time.Time) bool { return true }
	for _, l := range lives {
		if l.record.GetIp() == nil {
			finish(l, always)
		}
	}
	for _, l := range lives {
		if l.record.GetIp() != nil {
			finish(l, func(at time.Time) bool { // some SRV record names the host at that time
				return slices.ContainsFunc(lives, func(s *life) bool {
					return s.record.GetSrv() != nil && s.aliveAt(at) &&
						strings.EqualFold(s.record.GetSrv().GetTarget(), l.record.GetName())
				})
			})
		}
	}
	return lives
}

// touches reports whether a message says something that ends a life, or starts it again.
func touches(s spoken, l *life) bool {
	if !s.m.GetResponse() {
		return false
	}
	if instance := l.record; l.record.GetIp() == nil {
		name := instance.GetName()
		if instance.GetType() == typePTR {
			name = instance.GetPtr()
		}
		if slices.Contains(mdns.Withdrawn(s.m), strings.ToLower(name)) {
			return true
		}
	}
	return slices.ContainsFunc(s.m.GetRecords(), func(r *envelopev1.MdnsRecord) bool {
		id := idOf(r)
		replaced := r.GetCacheFlush() && r.GetTtlSeconds() > 0 && id.set() == l.id.set() && s.at.Sub(l.heard) >= time.Second
		return id == l.id || replaced
	})
}

// An eye that calls on time asks for every record of a service at every mark, reports exactly
// those sets that nobody answered for, and otherwise knows what was announced.
func TestPropertyTracker(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 3000) {
		r := rand.New(rand.NewPCG(seed, 1))
		all := conversation(r)
		expected := lives(all)

		var want []string
		for _, l := range expected {
			for _, at := range l.asked {
				want = append(want, fmt.Sprintf("%v: ask %s", at.Sub(t0), l.id.set()))
			}
			left := func(o *life) bool { return o != l && o.id.set() == l.id.set() && o.aliveAt(l.end) }
			if l.end != l.touched && len(l.asked) == 4 && !slices.ContainsFunc(expected, left) {
				want = append(want, fmt.Sprintf("%v: unanswered %s since %v, ran out at %v",
					l.end.Sub(t0), l.id.set(), l.heard.Sub(t0), l.ranOut().Sub(t0)))
			}
		}

		var got []string
		tracker := mdns.NewTracker()
		advance := func(until time.Time) {
			for next, ok := tracker.Next(); ok && !next.After(until); next, ok = tracker.Next() {
				due := tracker.Advance(next)
				for _, q := range due.Ask {
					got = append(got, fmt.Sprintf("%v: ask %s %s", next.Sub(t0), strings.ToLower(q.GetName()), typeName(q.GetType())))
				}
				for _, e := range due.Unanswered {
					u := e.GetMdns().GetUnanswered()
					got = append(got, fmt.Sprintf("%v: unanswered %s %s since %v, ran out at %v", next.Sub(t0),
						strings.ToLower(u.GetName()), typeName(u.GetType()),
						u.GetLastHeardAt().AsTime().Sub(t0), e.GetObservedAt().AsTime().Sub(t0)))
				}
				if again, ok := tracker.Next(); ok && !again.After(next) {
					t.Fatalf("seed %d: something is still due at %v\n%s", seed, again.Sub(t0), conversationText(all))
				}
			}
		}
		for i, s := range all {
			advance(s.at)
			tracker.Heard(s.at, s.m)
			look := s.at.Add(time.Duration(r.Int64N(int64(3 * time.Minute))))
			if i+1 < len(all) && look.Before(all[i+1].at) {
				advance(look)
				if diff := gocmp.Diff(instancesAt(expected, look), instancesText(tracker.Instances())); diff != "" {
					t.Fatalf("seed %d: at %v (-want +got):\n%s\n%s", seed, look.Sub(t0), diff, conversationText(all))
				}
			}
		}
		advance(all[len(all)-1].at.Add(1000 * time.Hour))

		// Several records of one set can be due together, and that's one question.
		slices.Sort(want)
		want = slices.Compact(want)
		slices.Sort(got)
		if diff := gocmp.Diff(want, got); diff != "" {
			t.Fatalf("seed %d (-want +got):\n%s\n%s", seed, diff, conversationText(all))
		}
		if cost, entries := tracker.Size(); cost != 0 || entries != 0 {
			t.Fatalf("seed %d: %d entries that cost %d are left\n%s", seed, entries, cost, conversationText(all))
		}
	}
}

func instancesAt(all []*life, at time.Time) []string {
	alive := slices.DeleteFunc(slices.Clone(all), func(l *life) bool { return !l.aliveAt(at) })
	slices.SortStableFunc(alive, func(a, b *life) int { return a.heard.Compare(b.heard) })
	records := make([]*envelopev1.MdnsRecord, len(alive))
	for i, l := range alive {
		records[i] = l.record
	}
	return instancesText(mdns.Assemble(records))
}

func instancesText(all []*mdns.Instance) []string {
	text := make([]string, len(all))
	for i, instance := range all {
		text[i] = fmt.Sprintf("%s at %v missing %s: %q", instance.Key(), instance.Addrs, questionsText(instance.Missing()), instance.Banner())
	}
	return text
}

// Whatever the driver does, and however little room there is, a report is only made if the
// tracker asked four times, waited for the last answer, and nobody spoke up.
func TestPropertyLateDriver(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 3000) {
		r := rand.New(rand.NewPCG(seed, 2))
		all := conversation(r)
		limit := 1 << 20
		if r.IntN(2) == 0 {
			limit = 600 + r.IntN(4000)
		}
		late := []time.Duration{1, time.Second, 10 * time.Second, time.Hour}[r.IntN(4)]
		tracker := mdns.NewSmallTracker(limit)
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d: %s\n%s", seed, fmt.Sprintf(format, args...), conversationText(all))
		}
		asked := map[string][]time.Time{}
		now := t0
		var heard []spoken
		advance := func(until time.Time) {
			for {
				next, ok := tracker.Next()
				if !ok {
					return
				}
				call := now
				if next.After(call) {
					call = next
				}
				if call = call.Add(time.Duration(r.Int64N(int64(late)))); call.After(until) {
					return
				}
				now = call
				due := tracker.Advance(now)
				if again, ok := tracker.Next(); ok && !again.After(now) {
					fail("something is still due at %v", again.Sub(t0))
				}
				for _, q := range due.Ask {
					set := strings.ToLower(q.GetName()) + " " + typeName(q.GetType())
					asked[set] = append(asked[set], now)
				}
				for _, e := range due.Unanswered {
					checkReport(fail, e, now, asked, heard)
				}
			}
		}
		for _, s := range all {
			advance(s.at)
			now = s.at
			tracker.Heard(now, s.m)
			heard = append(heard, s)
			if cost, _ := tracker.Size(); cost > limit {
				fail("the tracker has %d bytes, over its limit of %d", cost, limit)
			}
		}
		advance(now.Add(10_000 * time.Hour))
		if cost, entries := tracker.Size(); cost != 0 || entries != 0 {
			fail("%d entries that cost %d are left", entries, cost)
		}
	}
}

func checkReport(fail func(string, ...any), e *envelopev1.PassiveEvent, now time.Time, asked map[string][]time.Time, heard []spoken) {
	u := e.GetMdns().GetUnanswered()
	set := strings.ToLower(u.GetName()) + " " + typeName(u.GetType())
	last, ttl := u.GetLastHeardAt().AsTime(), time.Duration(u.GetTtlSeconds())*time.Second
	if len(u.GetQueriedAt()) != 4 || !e.GetObservedAt().AsTime().Equal(last.Add(ttl)) || e.GetSource() != nil {
		fail("a bad report: %v", e)
	}
	before := last
	for i, q := range u.GetQueriedAt() {
		at := q.AsTime()
		if !slices.Contains(asked[set], at) || !at.After(before) || at.Before(last.Add(ttl/100*time.Duration(80+5*i))) {
			fail("%s wasn't asked for at %v: %v", set, at.Sub(t0), e)
		}
		before = at
	}
	if now.Before(before.Add(time.Second)) || now.Before(last.Add(ttl)) {
		fail("no time to answer: %v at %v", e, now.Sub(t0))
	}
	found := false
	for _, s := range heard {
		for _, r := range mdns.Claims(s.m) {
			if idOf(r).set() != set || r.GetTtlSeconds() == 0 {
				continue
			}
			found = found || s.at.Equal(last) && r.GetTtlSeconds() == u.GetTtlSeconds()
			// Another record of the set that came later has to be over too.
			if over := s.at.Add(time.Duration(r.GetTtlSeconds()) * time.Second); s.at.After(last) && over.After(now) && !endedAfter(heard, s, r) {
				fail("%s was heard at %v, but reported at %v: %v", set, s.at.Sub(t0), now.Sub(t0), e)
			}
		}
	}
	if !found {
		fail("%s wasn't heard at %v: %v", set, last.Sub(t0), e)
	}
}

// endedAfter reports whether a later message ended or replaced a record.
func endedAfter(heard []spoken, s spoken, r *envelopev1.MdnsRecord) bool {
	l := &life{id: idOf(r), record: r, heard: s.at}
	return slices.ContainsFunc(heard, func(later spoken) bool { return later.at.After(s.at) && touches(later, l) })
}

// The order of a message's records doesn't matter.
func TestPropertyOrderInMessage(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 1000) {
		r := rand.New(rand.NewPCG(seed, 3))
		all := conversation(r)
		run := func(shuffle bool) []string {
			l := newLink()
			for _, s := range all {
				records := slices.Clone(s.m.GetRecords())
				if shuffle {
					r.Shuffle(len(records), func(i, j int) { records[i], records[j] = records[j], records[i] })
				}
				l.until(s.at.Sub(t0).Seconds())
				l.Heard(s.at, &envelopev1.MdnsMessage{Response: s.m.GetResponse(), Records: records})
			}
			l.until(1e6)
			lines := strings.Split(strings.ToLower(l.out.String()), "\n")
			slices.SortFunc(lines, cmp.Compare)
			return lines
		}
		if diff := gocmp.Diff(run(false), run(true)); diff != "" {
			t.Fatalf("seed %d (-want +got):\n%s\n%s", seed, diff, conversationText(all))
		}
	}
}

// Any two packets, at any times, leave a tracker that works.
func FuzzTracker(f *testing.F) {
	names := packets(f)
	for i, name := range names {
		f.Add(packet(f, name), packet(f, names[(i+1)%len(names)]), uint32(1000), uint16(1))
	}
	f.Add(packet(f, "parsers-mdns/response.hex"), packet(f, "parsers-mdns/goodbye.hex"), uint32(100_000), uint16(3000))
	f.Fuzz(func(t *testing.T, one, two []byte, pause uint32, late uint16) {
		tracker := mdns.NewSmallTracker(1 << 20)
		now := t0
		hear := func(payload []byte) {
			m, _ := mdns.Parse(payload)
			tracker.Heard(now, m)
			for _, i := range tracker.Instances() {
				checkInstance(t, i)
			}
		}
		advance := func(until time.Time) {
			for next, ok := tracker.Next(); ok && !next.After(until); next, ok = tracker.Next() {
				now = next.Add(time.Duration(late) * time.Millisecond)
				due := tracker.Advance(now)
				for _, q := range due.Ask {
					checkName(t, q.GetName())
				}
				for _, e := range due.Unanswered {
					if u := e.GetMdns().GetUnanswered(); len(u.GetQueriedAt()) != 4 || u.GetTtlSeconds() == 0 {
						t.Fatalf("a bad report: %v", e)
					}
				}
				if again, ok := tracker.Next(); ok && !again.After(now) {
					t.Fatalf("something is still due at %v", again)
				}
			}
		}
		hear(one)
		advance(now.Add(time.Duration(pause) * time.Millisecond))
		hear(two)
		advance(now.Add(100 * time.Hour))
		if cost, entries := tracker.Size(); cost != 0 || entries != 0 {
			t.Fatalf("%d entries that cost %d are left", entries, cost)
		}
	})
}
