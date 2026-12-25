package absence_test

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// keptFor is how long the outbox of an eye in these tests keeps anything, in minutes. After that
// much silence, it counts as gone.
const keptFor = 10 * 60

// lookout is one of several eyes on a network.
type lookout struct {
	name       string
	up, online bool
	// posted says that it's assigned to the network. Once it's revoked, that's for good.
	posted, revoked bool
	since, until    int // of its post, and when it was revoked
	heard           int // when anything last came from it
	waiting         []parcel
	watching        bool
	delay           int // how many steps its messages take
	ended           []absence.Post
	// saw holds the addresses that it has reported, since a minute: when it last didn't count as
	// being there. What's older than that doesn't open anything again.
	saw    map[string]bool
	lapsed int
}

// posts is what the caller knows of where the eye is to look.
func (e *lookout) posts(now int) []absence.Post {
	gone := -1
	if e.revoked {
		gone = e.until
	} else if now-e.heard >= keptFor {
		gone = e.heard + keptFor
	}
	out := slices.Clone(e.ended)
	if e.posted {
		out = append(out, absence.Post{Reporter: e.name, Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Swept: true, Every: interval, From: at(e.since)},
			absence.Post{Reporter: e.name, Space: "s1", Prefix: netip.MustParsePrefix("2001:db8::/64"), Every: interval, From: at(e.since)})
	}
	if gone >= 0 {
		for i := range out {
			if out[i].Until.IsZero() || out[i].Until.After(at(gone)) {
				out[i].Until = at(max(gone, minute(out[i].From)))
			}
		}
		out = append(out, away(e.name, gone))
	}
	return out
}

// Property: whatever happens to the eyes, a host is never given up while one of them sees it, or
// has seen it and can still come back, and nothing is held for ever by eyes that are gone. Eyes go down, go offline and catch up later, lose
// evidence, deliver late, are assigned elsewhere and back, are revoked, and never come back.
func TestPropertyEyesComeAndGo(t *testing.T) {
	t.Parallel()
	happened := map[string]int{}
	for seed := range seeds(t, 60) {
		if err := eyesComeAndGo(rand.New(rand.NewPCG(seed, 3)), happened); err != nil {
			t.Fatalf("seed %d fails; to run it alone: %s=%d %s=1\n%v", seed, seedOffset, seed, seedRounds, err)
		}
	}
	if os.Getenv(seedRounds) == "" {
		for _, what := range []string{"revoked", "unassigned", "assigned again", "too late to count as there", "back after too long", "unwatched", "absent", "loss"} {
			if happened[what] == 0 {
				t.Errorf("no seed had anything %s", what)
			}
		}
	}
}

func eyesComeAndGo(r *rand.Rand, happened map[string]int) error {
	const steps = 90 // sweeps, half an hour apart
	w, err := newWorld()
	if err != nil {
		return err
	}
	var hosts []host
	for i := range 4 {
		h := host{hw: fmt.Sprintf("00:00:5e:00:53:1%d", i), ip: fmt.Sprintf("192.0.2.%d", 10+i), v6: fmt.Sprintf("2001:db8::%d", 10+i), left: 1 << 30}
		if r.IntN(2) == 0 {
			h.came = 30 * r.IntN(steps/2)
		}
		if r.IntN(2) == 0 {
			h.left = h.came + 30*(1+r.IntN(steps))
		}
		hosts = append(hosts, h)
	}
	var eyes []*lookout
	for i := range 1 + r.IntN(3) {
		eyes = append(eyes, &lookout{name: fmt.Sprintf("eye%d", i+1), up: true, online: true, posted: r.IntN(5) > 0, delay: pick(r, 0, 0, 1, 3), saw: map[string]bool{}, lapsed: -1})
	}
	for n := range steps {
		start := 30 * n
		var seen []string // hosts that somebody has just reported
		for _, e := range eyes {
			switch r.IntN(60) {
			case 0:
				if e.posted {
					e.ended = append(e.ended, absence.Post{Reporter: e.name, Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Swept: true, From: at(e.since), Until: at(start)},
						absence.Post{Reporter: e.name, Space: "s1", Prefix: netip.MustParsePrefix("2001:db8::/64"), From: at(e.since), Until: at(start)})
					e.lapse(start)
					e.posted, e.waiting = false, nil // what it collected there isn't taken any more
					happened["unassigned"]++
				} else {
					e.posted, e.since = true, start
					happened["assigned again"]++
				}
			case 1:
				if !e.revoked {
					e.lapse(start)
					e.revoked, e.until, e.waiting = true, start, nil
					happened["revoked"]++
				}
			case 2, 3:
				e.up = false
			case 4, 5:
				e.online = false
			case 6, 7, 8, 9:
				e.up, e.online = true, true
			}
			if e.revoked {
				e.watching = false // it ends where its messages do
				continue
			}
			if e.up && e.posted {
				p := lookAround(r, e.name, hosts, start)
				if r.IntN(25) == 0 { // the marker comes ahead of what was collected after it
					happened["loss"]++
					p = parcel{started: start, gap: &absence.Gap{Reporter: e.name, From: p.run.StartedAt, Until: p.run.FinishedAt}}
				}
				e.waiting = append(e.waiting, p)
			}
			if !e.up || !e.online {
				e.watching = false // it ends where its messages do
				continue
			}
			if start-e.heard >= keptFor {
				happened["back after too long"]++
				e.waiting = slices.DeleteFunc(e.waiting, func(p parcel) bool { return p.started < start-keptFor })
			}
			e.heard = start + 3
			// Its watch goes as far as its messages do.
			for len(e.waiting) > 0 && e.waiting[0].started <= start-30*e.delay {
				p := e.waiting[0]
				e.waiting = e.waiting[1:]
				if newest := lastWatch(w, e.name); !e.watching || newest != nil && minute(newest.Until) < p.started-30 { // it was down in between
					w.watches, e.watching = append(w.watches, absence.Watch{Reporter: e.name, From: at(p.started)}), true
				}
				lastWatch(w, e.name).Until = at(p.started + 3)
				if err := give(w, p, start+3); err != nil {
					return fmt.Errorf("minute %d: %w", start+3, err)
				}
				for _, o := range p.obs {
					e.saw[o.IP.String()] = e.saw[o.IP.String()] || p.started > e.lapsed
				}
				if p.gap == nil && p.started == start && p.run.Complete {
					for _, h := range hosts {
						if h.there(start) {
							seen = append(seen, h.hw)
						}
					}
				}
			}
		}
		w.posts = nil
		for _, e := range eyes {
			w.posts = append(w.posts, e.posts(start+5)...)
			if !e.revoked && start+5-e.heard >= keptFor {
				happened["too late to count as there"]++
				e.lapse(start + 5)
			}
		}
		if _, err := w.decide(at(start + 5)); err != nil {
			return fmt.Errorf("minute %d: %w", start+5, err)
		}
		for _, h := range hosts {
			// If it's there, whoever looks finds it. So as long as one that found it can come back, it
			// stays, whatever happens to the others.
			known := func(ip string) bool {
				return h.there(start) && slices.ContainsFunc(eyes, func(e *lookout) bool { return e.saw[ip] })
			}
			if !known(h.ip) && !known(h.v6) && !slices.Contains(seen, h.hw) {
				continue
			}
			for _, ip := range []string{h.ip, h.v6} {
				if !known(ip) && !slices.Contains(seen, h.hw) {
					continue
				}
				if _, held := w.Holder(identity.AddrKey{Space: "s1", IP: netip.MustParseAddr(ip)}); !held {
					return fmt.Errorf("minute %d: %s was given up, but %s is there, and an eye that knows it is too (just seen: %v)", start+5, ip, h.hw, slices.Contains(seen, h.hw))
				}
			}
			if d, _ := w.owner(h.hw); d.Status != identity.StatusActive {
				return fmt.Errorf("minute %d: %s is %s, but it's there, and an eye that knows it is too", start+5, h.hw, d.Status)
			}
		}
	}
	// From now on, some of the eyes work, and the others stay as they are. Nobody has to be patient
	// for longer than an outbox lasts.
	working := false
	for n := steps; n < steps+(keptFor+6*60)/30; n++ {
		start := 30 * n
		w.posts = nil
		for _, e := range eyes {
			if e.up && e.online && !e.revoked && e.posted {
				working = true
				e.heard, e.waiting = start+3, nil
				p := lookAround(nil, e.name, nil, start) // and nobody is there any more
				w.watches = append(w.watches, absence.Watch{Reporter: e.name, From: at(start - 30), Until: at(start + 3)})
				if err := give(w, p, start+3); err != nil {
					return fmt.Errorf("minute %d: %w", start+3, err)
				}
			}
			if e.up && e.online && !e.revoked {
				e.heard = start + 3
			}
			w.posts = append(w.posts, e.posts(start+5)...)
		}
		if _, err := w.decide(at(start + 5)); err != nil {
			return fmt.Errorf("minute %d: %w", start+5, err)
		}
	}
	for _, b := range w.AllBindings() {
		if b.Open() {
			return fmt.Errorf("%s still has %s, but everyone is gone (somebody works: %v)", b.MAC, b.Addr.IP, working)
		}
		happened[string(b.CloseReason)]++
	}
	for _, d := range w.AllDevices() {
		if d.Status == identity.StatusActive {
			return fmt.Errorf("device %v is still active, but everyone is gone (somebody works: %v)", d.MACs[0].MAC, working)
		}
	}
	return nil
}

// lastWatch returns an eye's newest watch, or nil.
func lastWatch(w *world, eye string) *absence.Watch {
	for i := len(w.watches) - 1; i >= 0; i-- {
		if w.watches[i].Reporter == eye {
			return &w.watches[i]
		}
	}
	return nil
}

// lapse says that nobody waits for the eye any more.
func (e *lookout) lapse(now int) {
	clear(e.saw)
	e.lapsed = now
}

// lookAround is what an eye collects in one sweep. Without r, nothing goes wrong.
func lookAround(r *rand.Rand, eye string, hosts []host, start int) parcel {
	p := parcel{started: start}
	partial := r != nil && r.IntN(10) == 0
	for _, h := range hosts {
		if !h.there(start) {
			continue
		}
		if !partial || r.IntN(2) == 0 {
			p.obs = append(p.obs, saw(identity.MethodARPSweep, start+1, h.ip, h.hw))
		}
		p.obs = append(p.obs, saw(identity.MethodND, start+2, h.v6, h.hw))
	}
	for i := range p.obs {
		p.obs[i].Reporter = eye
	}
	x := arpSweep(start, by(eye), func(r *absence.Run) { r.Range = "range of " + eye })
	x.FinishedAt, x.Complete = at(start+2), !partial
	p.run = &x
	return p
}

// give delivers a parcel.
func give(w *world, p parcel, now int) error {
	if p.gap != nil {
		w.gaps = append(w.gaps, w.rules.RecordGap(*p.gap, at(now)))
		return nil
	}
	for i := range p.obs {
		p.obs[i].ReceivedAt = at(now)
	}
	p.run.ReceivedFrom, p.run.ReceivedUntil = at(now), at(now)
	if err := w.observe(at(now), nil, p.obs...); err != nil {
		return err
	}
	_, err := w.decide(at(now), w.rules.Record(*p.run, at(now)))
	return err
}
