package ssdp_test

import (
	"fmt"
	"iter"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/parsers/ssdp"
)

var t0 = time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC)

func at(seconds int) time.Time { return t0.Add(time.Duration(seconds) * time.Second) }

const (
	player   = "uuid:1::urn:a:device:MediaRenderer:1"
	playerAt = "http://192.0.2.40:49152/description.xml"
)

func endedText(all []ssdp.Ended) string {
	s := make([]string, len(all))
	for i, e := range all {
		why := "expired"
		if e.Goodbye {
			why = "goodbye"
		}
		s[i] = fmt.Sprintf("%s at %v: %s at %v", e.USN, e.Addr, why, e.At.Sub(t0))
	}
	return strings.Join(s, "\n")
}

func TestLease(t *testing.T) {
	t.Parallel()
	noAge := alive(player, playerAt, 0)
	noAge.MaxAgeSeconds = nil
	updated := byebye(player)
	updated.NotifySubtype = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_UPDATE.Enum()
	search := &envelopev1.SsdpEvent{Type: envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH}
	response := alive(player, playerAt, 60)
	response.Type, response.NotifySubtype = envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE, nil

	type heard struct {
		at int
		e  *envelopev1.SsdpEvent
	}
	for name, tc := range map[string]struct {
		heard   []heard
		ends    int
		goodbye bool
	}{
		"max-age":                          {[]heard{{0, alive(player, playerAt, 100)}}, 100, false},
		"no max-age":                       {[]heard{{0, noAge}}, 1800, false},
		"a search response":                {[]heard{{5, response}}, 65, false},
		"announced again":                  {[]heard{{0, alive(player, playerAt, 100)}, {50, alive(player, playerAt, 100)}}, 150, false},
		"announced again, for less":        {[]heard{{0, alive(player, playerAt, 100)}, {10, alive(player, playerAt, 20)}}, 30, false},
		"an older announcement comes late": {[]heard{{50, alive(player, playerAt, 100)}, {0, alive(player, playerAt, 1000)}}, 150, false},
		"a goodbye":                        {[]heard{{0, alive(player, playerAt, 100)}, {40, byebye(player)}}, 40, true},
		"a goodbye that comes first":       {[]heard{{40, byebye(player)}, {0, alive(player, playerAt, 100)}}, 40, true},
		"back after a goodbye":             {[]heard{{40, byebye(player)}, {41, alive(player, playerAt, 100)}}, 141, false},
		"a goodbye when it's over":         {[]heard{{0, alive(player, playerAt, 100)}, {100, byebye(player)}}, 100, false},
		"an update and a search":           {[]heard{{0, alive(player, playerAt, 100)}, {50, updated}, {60, search}}, 100, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var l ssdp.Lease
			for _, h := range tc.heard {
				l = l.Heard(at(h.at), h.e)
			}
			ends, goodbye := l.Ends()
			if !ends.Equal(at(tc.ends)) || goodbye != tc.goodbye {
				t.Errorf("ends at %v, goodbye %v", ends.Sub(t0), goodbye)
			}
			if !l.Open(ends.Add(-1)) || l.Open(ends) {
				t.Error("it isn't open until then")
			}
		})
	}
	if (ssdp.Lease{}).Open(t0) || (ssdp.Lease{}).Heard(t0, byebye(player)).Open(t0.Add(-1)) {
		t.Error("open, but never announced")
	}
}

func TestTracker(t *testing.T) {
	t.Parallel()
	tr := ssdp.NewTracker()
	if _, ok := tr.Next(); ok {
		t.Error("an empty tracker has something to do")
	}
	tr.Heard(at(0), alive(player, playerAt, 100))
	tr.Heard(at(1), alive(strings.ToUpper(player), "http://[2001:db8::40]/", 100)) // over IPv6 too
	tr.Heard(at(2), alive("uuid:2", "http://192.0.2.41/", 50))
	tr.Heard(at(3), alive("uuid:3", "http://player.example/", 1)) // nobody's
	tr.Heard(at(3), alive("", playerAt, 1))
	if next, ok := tr.Next(); !ok || !next.Equal(at(52)) {
		t.Errorf("next at %v", next)
	}
	if got := endedText(tr.Advance(at(52))); got != "uuid:2 at 192.0.2.41: expired at 52s" {
		t.Errorf("got %s", got)
	}
	if got := len(tr.Services()); got != 2 {
		t.Errorf("%d services", got)
	}
	tr.Heard(at(60), byebye(player))
	if got := len(tr.Services()); got != 2 { // until Advance says otherwise
		t.Errorf("%d services", got)
	}
	want := player + " at 192.0.2.40: goodbye at 1m0s\n" + player + " at 2001:db8::40: goodbye at 1m0s"
	if diff := cmp.Diff(strings.ToLower(want), endedText(tr.Advance(at(61)))); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	// Announcements from before the goodbye don't bring it back, and neither does one that's
	// already over.
	tr.Heard(at(59), alive(player, playerAt, 1000))
	tr.Heard(at(2), alive("uuid:2", "http://192.0.2.41/", 50))
	if got := tr.Services(); len(got) != 0 {
		t.Errorf("back: %v", got)
	}
	tr.Heard(at(62), alive(player, playerAt, 100))
	if got := tr.Services(); len(got) != 1 {
		t.Errorf("not back: %v", got)
	}
	tr.Advance(at(1_000_000))
	if cost, entries := tr.Size(); cost != 0 || entries != 0 {
		t.Errorf("%d entries that cost %d are left", entries, cost)
	}
}

func TestTrackerIsBounded(t *testing.T) {
	t.Parallel()
	const limit = 10_000
	tr := ssdp.NewSmallTracker(limit)
	tr.Heard(at(0), alive(player, playerAt, 100))
	for i := range 1000 {
		tr.Heard(at(1), alive(fmt.Sprintf("uuid:x%d", i), playerAt, 1000))
		tr.Heard(at(1), byebye(fmt.Sprintf("uuid:y%d", i)))
		if cost, _ := tr.Size(); cost > limit {
			t.Fatalf("%d bytes after %d", cost, i)
		}
	}
	if tr.Refused() == 0 {
		t.Error("nothing was refused")
	}
	// What's known already still ends when it should, even if the goodbye isn't remembered.
	tr.Heard(at(50), byebye(player))
	if got := tr.Advance(at(50)); len(got) != 1 || !got[0].Goodbye {
		t.Errorf("got %s", endedText(got))
	}
}

// seeds yields a fixed set of seeds, unless the environment says otherwise:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=500000 go test -run TestProperty ./internal/parsers/ssdp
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

type spoken struct {
	at time.Time
	e  *envelopev1.SsdpEvent
}

func spokenText(all []spoken) string {
	var b strings.Builder
	for _, s := range all {
		fmt.Fprintf(&b, "%v: %s", s.at.Sub(t0), eventText(s.e))
	}
	return b.String()
}

// Whatever order the messages come in, however often, and whenever the driver looks, the
// services that are left are those whose newest announcement is still good and came after the
// newest goodbye.
func TestPropertyTracker(t *testing.T) {
	t.Parallel()
	addresses := []string{"192.0.2.40", "192.0.2.41", "2001:db8::40"}
	for seed := range seeds(t, 5000) {
		r := rand.New(rand.NewPCG(seed, 1))
		var all []spoken
		moments := r.Perm(2000)
		for i := range 1 + r.IntN(12) {
			usn := []string{"uuid:1", "UUID:1", "uuid:2::upnp:rootdevice"}[r.IntN(3)]
			e := byebye(usn)
			if r.IntN(3) > 0 {
				a := netip.MustParseAddr(addresses[r.IntN(len(addresses))])
				e = alive(usn, "http://"+netip.AddrPortFrom(a, 80).String()+"/", []uint32{0, 10, 100, 100, 1000}[r.IntN(5)])
			}
			all = append(all, spoken{at(moments[i]), e})
		}
		end := at(2000 + r.IntN(1500)) // after everything was observed
		fail := func(format string, args ...any) {
			t.Helper()
			t.Fatalf("seed %d, until %v: %s\n%s", seed, end.Sub(t0), fmt.Sprintf(format, args...), spokenText(all))
		}

		want := map[ssdp.Service]bool{}
		for _, s := range all {
			a, ok := ssdp.Addr(s.e)
			if !ok {
				continue
			}
			usn := strings.ToLower(s.e.GetUsn())
			newest := !slices.ContainsFunc(all, func(o spoken) bool {
				b, announced := ssdp.Addr(o.e)
				return strings.ToLower(o.e.GetUsn()) == usn && o.at.After(s.at) && (!announced || a == b)
			})
			if newest && end.Before(s.at.Add(time.Duration(s.e.GetMaxAgeSeconds())*time.Second)) {
				want[ssdp.Service{USN: usn, Addr: a}] = true
			}
		}

		// Deliver everything in some order, and some of it twice, with the driver at work.
		tr := ssdp.NewTracker()
		order := append(slices.Clone(all), all[:r.IntN(len(all)+1)]...)
		r.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		now := t0
		for _, s := range order {
			tr.Heard(s.at, s.e)
			if r.IntN(2) == 0 && now.Before(end) {
				now = now.Add(time.Duration(r.Int64N(int64(end.Sub(now)) + 1)))
				for _, e := range tr.Advance(now) {
					if e.At.After(now) {
						fail("ended in the future: %s", endedText([]ssdp.Ended{e}))
					}
				}
				if next, ok := tr.Next(); ok && !next.After(now) {
					fail("something is still due at %v", next.Sub(t0))
				}
			}
		}
		tr.Advance(end)
		got := map[ssdp.Service]bool{}
		for s := range maps.Keys(tr.Services()) {
			got[s] = true
		}
		if diff := cmp.Diff(want, got, cmp.Comparer(func(a, b netip.Addr) bool { return a == b })); diff != "" {
			fail("(-want +got):\n%s", diff)
		}
		tr.Advance(end.Add(48 * time.Hour))
		if cost, entries := tr.Size(); cost != 0 || entries != 0 {
			fail("%d entries that cost %d are left", entries, cost)
		}
	}
}

// Delivered in order and on time, each service ends once for each time it began, at the
// moment its lease says.
func TestPropertyEndsOnTime(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		r := rand.New(rand.NewPCG(seed, 2))
		moments := r.Perm(500)[:1+r.IntN(10)]
		slices.Sort(moments)
		var all []spoken
		var want, got []string
		var lease ssdp.Lease
		tr := ssdp.NewTracker()
		collect := func(until time.Time) {
			for next, ok := tr.Next(); ok && !next.After(until); next, ok = tr.Next() {
				got = append(got, endedText(tr.Advance(next)))
			}
		}
		end := func(until time.Time) {
			if at, goodbye := lease.Ends(); !lease.Announced.IsZero() && !at.After(until) {
				want = append(want, endedText([]ssdp.Ended{{
					Service: ssdp.Service{USN: "uuid:1", Addr: netip.MustParseAddr("192.0.2.40")}, At: at, Goodbye: goodbye,
				}}))
				lease = ssdp.Lease{}
			}
		}
		for _, m := range moments {
			s := spoken{at(m), byebye("uuid:1")}
			if r.IntN(3) > 0 {
				s.e = alive("uuid:1", playerAt, uint32(1+r.IntN(200)))
			}
			all = append(all, s)
			collect(s.at)
			end(s.at)
			tr.Heard(s.at, s.e)
			if ssdp.Announces(s.e) || !lease.Announced.IsZero() {
				lease = lease.Heard(s.at, s.e)
			}
			collect(s.at)
			end(s.at)
		}
		collect(at(10_000))
		end(at(10_000))
		if diff := cmp.Diff(want, got); diff != "" {
			t.Fatalf("seed %d (-want +got):\n%s\n%s", seed, diff, spokenText(all))
		}
	}
}
