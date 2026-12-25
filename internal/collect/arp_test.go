package collect

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func sweepRows(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetArpSweep().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		out = append(out, fmt.Sprintf("%v %v", a, macAddr(r.Mac)))
	}
	return out
}

// refreshRows returns each pair, and whether it answered.
func refreshRows(s *envelopev1.SnapshotChunk) []string {
	var out []string
	for _, r := range s.GetArpRefresh().GetRows() {
		a, _ := netip.AddrFromSlice(r.Ip)
		out = append(out, fmt.Sprintf("%v %v %v", a, macAddr(r.Mac), r.RepliedAt != nil))
	}
	return out
}

func row(a string, m macAddr) string { return fmt.Sprintf("%s %v", a, m) }

func skipped(s *envelopev1.SnapshotChunk) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range s.Header.Target.GetRange().Skipped {
		a, _ := netip.AddrFromSlice(p.NetworkIp)
		out = append(out, netip.PrefixFrom(a, int(p.Length)))
	}
	return out
}

func TestARPFrame(t *testing.T) {
	p := arpPacket{op: arpRequest, senderMAC: eyeMAC, senderIP: ip("192.0.2.2"), targetIP: ip("192.0.2.9")}
	frame := appendARP(nil, eyeMAC, broadcastMAC, p)
	want := []byte{
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0, 0x5e, 0, 0x53, 0xee, 0x08, 0x06,
		0, 1, 8, 0, 6, 4, 0, 1,
		0x02, 0, 0x5e, 0, 0x53, 0xee, 192, 0, 2, 2,
		0, 0, 0, 0, 0, 0, 192, 0, 2, 9,
	}
	if !bytes.Equal(frame, want) {
		t.Fatalf("got  % x\nwant % x", frame, want)
	}
	// Ethernet pads short frames.
	if got, ok := parseARP(append(frame, make([]byte, 18)...)); !ok || got != p {
		t.Errorf("read back as %+v, %v", got, ok)
	}
	for name, change := range map[string]func([]byte) []byte{
		"cut short":         func(b []byte) []byte { return b[:41] },
		"another EtherType": func(b []byte) []byte { b[13] = 0; return b },
		"not for IPv4":      func(b []byte) []byte { b[17] = 1; return b },
		"long addresses":    func(b []byte) []byte { b[18] = 8; return b },
		"empty":             func([]byte) []byte { return nil },
	} {
		if _, ok := parseARP(change(bytes.Clone(frame))); ok {
			t.Errorf("a frame that's %s was read as ARP", name)
		}
	}
}

func TestSweepAsksEveryAddressAndReportsReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(
			&arpHost{mac: mac(9), ip: ip("192.0.2.9"), delay: 3 * time.Millisecond},
			&arpHost{mac: mac(1), ip: ip("192.0.2.1"), delay: 900 * time.Millisecond},
			&arpHost{mac: mac(4), ip: ip("192.0.2.9"), delay: time.Millisecond}, // two hosts on one address
		)
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		start := time.Now()
		s := mustRun(t, e, sweepJob)
		mustComplete(t, s)

		var want []netip.Addr
		for a := range hosts(cidr("192.0.2.0/28")) {
			if a != ip("192.0.2.2") { // the eye itself
				want = append(want, a)
			}
		}
		if got := w.asked(); !slices.Equal(got, want) {
			t.Errorf("asked for %v, want %v", got, want)
		}
		if got, want := sweepRows(s), []string{row("192.0.2.1", mac(1)), row("192.0.2.9", mac(4)), row("192.0.2.9", mac(9))}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
		// 192.0.2.1 was asked first, and took 900 ms.
		if got := s.GetArpSweep().Rows[0].RepliedAt.AsTime(); !got.Equal(start.Add(900 * time.Millisecond)) {
			t.Errorf("the reply is from %v after the start, want 900ms", got.Sub(start))
		}
		h := s.Header
		if !h.StartedAt.AsTime().Equal(start) || !h.CompletedAt.AsTime().Equal(time.Now()) {
			t.Errorf("the run is from %v to %v", h.StartedAt.AsTime(), h.CompletedAt.AsTime())
		}
		r := h.Target.GetRange()
		if r.RangeId != "r1" || r.AddressSpaceId != testSpace || r.GetInterfaceName() != testLink ||
			r.Prefix.Length != 28 || !bytes.Equal(r.Prefix.NetworkIp, []byte{192, 0, 2, 0}) {
			t.Errorf("target %v", r)
		}
		if got := skipped(s); !slices.Equal(got, cidrs("192.0.2.2/32")) {
			t.Errorf("skipped %v, want the eye's own address", got)
		}
		if s.ChunkCount != 1 || len(h.SnapshotId) != 26 {
			t.Errorf("chunk count %d, ID %q", s.ChunkCount, h.SnapshotId)
		}
	})
}

func TestSweepOfAnEmptyRangeHasRowsWithNothingInThem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := mustRun(t, newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/28")), sweepJob)
		mustComplete(t, s)
		if s.GetArpSweep() == nil || len(s.GetArpSweep().Rows) != 0 {
			t.Errorf("rows %v, want a message with none", s.Rows)
		}
	})
}

func TestSweepIgnoresWhatDoesNotAnswerIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28", "192.0.2.5/32"))
		reply := func(m macAddr, from string, to string) []byte {
			return appendARP(nil, m, eyeMAC, arpPacket{op: arpReply, senderMAC: m, senderIP: ip(from), targetMAC: eyeMAC, targetIP: ip(to)})
		}
		request := reply(mac(7), "192.0.2.7", "192.0.2.2")
		request[21] = arpRequest
		once := false
		w.hear = func([]byte) {
			if once {
				return
			}
			once = true
			w.deliver(0, reply(mac(14), "192.0.2.14", "192.0.2.2"))                         // before it was asked
			w.deliver(500*time.Millisecond, reply(mac(9), "192.0.2.9", "192.0.2.9"))        // an announcement
			w.deliver(500*time.Millisecond, reply(mac(5), "192.0.2.5", "192.0.2.2"))        // excluded
			w.deliver(500*time.Millisecond, reply(mac(99), "192.0.2.99", "192.0.2.2"))      // outside the range
			w.deliver(500*time.Millisecond, reply(macAddr{}, "192.0.2.6", "192.0.2.2"))     // no MAC
			w.deliver(500*time.Millisecond, reply(broadcastMAC, "192.0.2.6", "192.0.2.2"))  // a group
			w.deliver(500*time.Millisecond, reply(mac(8), "192.0.2.8", "192.0.2.2")[:30])   // cut short
			w.deliver(500*time.Millisecond, request)                                        // a question
			w.deliver(500*time.Millisecond, reply(mac(10), "192.0.2.10", "192.0.2.2"))      // the only answer
			w.deliver(600*time.Millisecond, reply(mac(10), "192.0.2.10", "192.0.2.2"))      // and again
			w.deliver(500*time.Millisecond, append(make([]byte, 12), 0x08, 0x00, 1, 2, 3))  // IPv4
			w.deliver(500*time.Millisecond, reply(eyeMAC, "192.0.2.2", "192.0.2.2"))        // the eye's own address
			w.deliver(5*time.Second, reply(mac(11), "192.0.2.11", "192.0.2.2"))             // too late
			w.deliver(500*time.Millisecond, reply(mac(12), "192.0.2.12", "198.51.100.200")) // to someone else
		}
		s := mustRun(t, e, sweepJob)
		mustComplete(t, s)
		if got, want := sweepRows(s), []string{row("192.0.2.10", mac(10))}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
	})
}

func TestSweepLimitsTheMACsOfOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		var flood []*arpHost
		for i := range 40 {
			flood = append(flood, &arpHost{mac: mac(byte(i + 1)), ip: ip("192.0.2.9"), delay: time.Duration(i) * time.Millisecond})
		}
		w.arpHosts(flood...)
		s := mustRun(t, newTestEngine(t, w, attachedConfig("192.0.2.0/28")), sweepJob)
		if len(s.GetArpSweep().Rows) != maxMACsPerIP {
			t.Errorf("%d rows, want %d", len(s.GetArpSweep().Rows), maxMACsPerIP)
		}
		if !s.Header.Complete || len(s.Header.Errors) != 1 {
			t.Errorf("complete %v, errors %v; want a complete run with a note", s.Header.Complete, s.Header.Errors)
		}
	})
}

func TestSweepAsksASilentHostItKnowsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		h := &arpHost{mac: mac(9), ip: ip("192.0.2.9")}
		w.arpHosts(h)
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		mustRun(t, e, sweepJob)
		h.deaf = 1
		w.sent = nil
		s := mustRun(t, e, sweepJob)
		mustComplete(t, s)
		if got, want := sweepRows(s), []string{row("192.0.2.9", mac(9))}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
		// 13 addresses once, and only the known one twice.
		if asked := w.asked(); len(asked) != 14 || asked[13] != ip("192.0.2.9") {
			t.Errorf("asked for %v", asked)
		}
	})
}

func TestSweepsForgetHostsThatHaveLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(9), ip: ip("192.0.2.9")})
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		mustRun(t, e, sweepJob)
		w.arpHosts()
		known := func() int { return len(e.known.pairs(testLink, cidr("192.0.2.0/24"))) }
		w.dropped = 1
		for range forgetAfter {
			mustRun(t, e, sweepJob)
		}
		if known() != 1 {
			t.Error("sweeps that couldn't tell made the eye forget")
		}
		w.dropped = 0
		for i := range forgetAfter {
			if known() != 1 {
				t.Errorf("it was forgotten after %d sweeps", i)
			}
			mustComplete(t, mustRun(t, e, sweepJob))
		}
		if known() != 0 {
			t.Error("a host that has left is still asked for")
		}
	})
}

func TestSweepLeavesOutItsNetworkAddressEvenIfItIsKnown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(16), ip: ip("192.0.2.16")}, &arpHost{mac: mac(31), ip: ip("192.0.2.31")})
		cfg := attachedConfig("192.0.2.16/28")
		cfg.Ranges = append(cfg.Ranges, Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.0/24"), Interface: testLink})
		e := newTestEngine(t, w, cfg)
		if got := sweepRows(mustRun(t, e, Job{Method: sweepJob.Method, Range: "r2"})); len(got) != 2 {
			t.Errorf("rows of the wider range: %q", got)
		}
		w.sent = nil
		if got := sweepRows(mustRun(t, e, sweepJob)); len(got) != 0 {
			t.Errorf("rows %q, want none", got)
		}
		if asked := w.asked(); len(asked) != 14 {
			t.Errorf("asked for %v", asked)
		}
	})
}

func TestRefreshAsksEachKnownHostAtItsOwnMAC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		stays, leaves := &arpHost{mac: mac(9), ip: ip("192.0.2.9")}, &arpHost{mac: mac(4), ip: ip("192.0.2.4")}
		w.arpHosts(stays, leaves)
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))

		if s := mustRun(t, e, refreshJob); !s.Header.Complete || s.GetArpRefresh() == nil || len(w.sent) > 0 {
			t.Errorf("a refresh with nothing known sent %d frames, and got %v", len(w.sent), s)
		}
		mustRun(t, e, sweepJob)
		w.sent = nil
		// Someone else has the address now. That's no answer from the pair that was asked.
		w.arpHosts(stays, &arpHost{mac: mac(5), ip: ip("192.0.2.4")})
		silent := []string{row("192.0.2.4", mac(4)) + " false", row("192.0.2.9", mac(9)) + " true"}
		for i := range forgetAfter {
			s := mustRun(t, e, refreshJob)
			mustComplete(t, s)
			if got := refreshRows(s); !slices.Equal(got, silent) {
				t.Errorf("refresh %d: rows %q, want %q", i, got, silent)
			}
		}
		// The silent one was asked twice each time, and each was asked at its own MAC.
		to := map[macAddr]int{}
		for _, s := range w.sent {
			to[macAddr(s.frame)]++
		}
		if want := map[macAddr]int{mac(4): 2 * forgetAfter, mac(9): forgetAfter}; !maps.Equal(to, want) {
			t.Errorf("frames sent to each MAC: %v, want %v", to, want)
		}
		if got := refreshRows(mustRun(t, e, refreshJob)); !slices.Equal(got, silent[1:]) {
			t.Errorf("rows %q: the pair that left is still asked for", got)
		}
	})
}

func TestRefreshLeavesOutWhatWasExcludedSince(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(9), ip: ip("192.0.2.9")}, &arpHost{mac: mac(4), ip: ip("192.0.2.4")})
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		mustRun(t, e, sweepJob)
		if err := e.Apply(attachedConfig("192.0.2.0/28", "192.0.2.4/32")); err != nil {
			t.Fatal(err)
		}
		w.sent = nil
		s := mustRun(t, e, refreshJob)
		mustComplete(t, s)
		if got, want := refreshRows(s), []string{row("192.0.2.9", mac(9)) + " true"}; !slices.Equal(got, want) {
			t.Errorf("rows %q, want %q", got, want)
		}
		if got := w.asked(); !slices.Equal(got, []netip.Addr{ip("192.0.2.9")}) {
			t.Errorf("asked for %v", got)
		}
	})
}

func TestAnIncompleteRefreshIsNoMiss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		w.arpHosts(&arpHost{mac: mac(9), ip: ip("192.0.2.9")})
		e := newTestEngine(t, w, attachedConfig("192.0.2.0/28"))
		mustRun(t, e, sweepJob)
		w.arpHosts()
		w.dropped = 1
		for range forgetAfter + 1 {
			wantIncomplete(t, mustRun(t, e, refreshJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
		}
		if got := e.known.pairs(testLink, cidr("192.0.2.0/24")); len(got) != 1 {
			t.Errorf("known pairs %v: runs that couldn't tell made the eye forget", got)
		}
	})
}

func TestAttachedRangesFailClosed(t *testing.T) {
	const badInterface = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE
	for name, c := range map[string]struct {
		prefix string
		change func(*hostLink)
		code   envelopev1.SnapshotErrorCode
	}{
		"the interface is missing":           {"192.0.2.0/24", func(l *hostLink) { l.name = "vlan6" }, badInterface},
		"the interface is down":              {"192.0.2.0/24", func(l *hostLink) { l.ready = false }, badInterface},
		"it has no Ethernet address":         {"192.0.2.0/24", func(l *hostLink) { l.mac = nil }, badInterface},
		"it leads to a container":            {"192.0.2.0/24", func(l *hostLink) { l.kind = "veth" }, badInterface},
		"it has no address":                  {"192.0.2.0/24", func(l *hostLink) { l.addrs = nil }, badInterface},
		"its subnet is another one":          {"192.0.2.0/24", func(l *hostLink) { l.addrs = cidrs("198.51.100.2/24") }, badInterface},
		"its subnet is smaller than a range": {"192.0.2.0/24", func(l *hostLink) { l.addrs = cidrs("192.0.2.2/25") }, badInterface},
		"the range is IPv6":                  {"2001:db8::/64", func(*hostLink) {}, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED},
	} {
		for _, job := range []Job{sweepJob, refreshJob} {
			t.Run(name+"/"+job.Method.String(), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := &wire{}
					e := newTestEngine(t, w, attachedConfig(c.prefix))
					e.host = func() (hostState, error) {
						h := testHost()
						c.change(&h.links[1])
						return h, nil
					}
					s := mustRun(t, e, job)
					wantIncomplete(t, s, c.code)
					if s.Rows == nil {
						t.Error("the snapshot has no rows message")
					}
					if len(w.sent) > 0 {
						t.Errorf("%d frames were sent", len(w.sent))
					}
				})
			})
		}
	}
}

func TestSweepLosesItsInterface(t *testing.T) {
	const badInterface = envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE
	for name, c := range map[string]struct {
		during func(*atomic.Pointer[hostState], *wire)
		code   envelopev1.SnapshotErrorCode
	}{
		"sending fails":            {func(_ *atomic.Pointer[hostState], w *wire) { w.mu.Lock(); w.sendErr = unix.ENXIO; w.mu.Unlock() }, badInterface},
		"receiving fails":          {func(_ *atomic.Pointer[hostState], w *wire) { w.fail(unix.ENETDOWN) }, badInterface},
		"its queue stays full":     {func(_ *atomic.Pointer[hostState], w *wire) { w.mu.Lock(); w.sendErr = unix.ENOBUFS; w.mu.Unlock() }, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL},
		"it's gone at the end":     {func(host *atomic.Pointer[hostState], _ *wire) { host.Store(&hostState{}) }, badInterface},
		"its carrier was gone":     {func(host *atomic.Pointer[hostState], _ *wire) { host.Store(flapped()) }, badInterface},
		"the kernel dropped a lot": {func(_ *atomic.Pointer[hostState], w *wire) { w.mu.Lock(); w.dropped = 3; w.mu.Unlock() }, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &wire{}
				w.arpHosts(&arpHost{mac: mac(1), ip: ip("192.0.2.1")})
				e := newTestEngine(t, w, attachedConfig("192.0.2.0/24"))
				var host atomic.Pointer[hostState]
				host.Store(new(testHost()))
				e.host = func() (hostState, error) { return *host.Load(), nil }
				time.AfterFunc(time.Second+time.Millisecond, func() { c.during(&host, w) })
				s := mustRun(t, e, sweepJob)
				wantIncomplete(t, s, c.code)
				// What it heard until then is still good.
				if got, want := sweepRows(s), []string{row("192.0.2.1", mac(1))}; !slices.Equal(got, want) {
					t.Errorf("rows %q, want %q", got, want)
				}
			})
		})
	}
}

func flapped() *hostState {
	h := testHost()
	h.links[1].flaps += 2
	return &h
}

// A hostile or a busy link, a stop at any moment, and any mix of exclusions and rates: the
// three promises of the package hold, and a complete sweep finds exactly what's there.
func TestPropertyARP(t *testing.T) {
	for seed := range seeds(t, 300) {
		rnd := randomFor(seed)
		synctest.Test(t, func(t *testing.T) {
			var exclude []string
			for range rnd.IntN(5) {
				exclude = append(exclude, netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))}), 26+rnd.IntN(7)).String())
			}
			cfg := attachedConfig(netip.PrefixFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))}), 24+rnd.IntN(9)).Masked().String())
			cfg.Interfaces[0].Rate = 1 + rnd.IntN(400)
			own := 0
			if rnd.IntN(2) == 0 {
				own = 1 + rnd.IntN(400)
				cfg.Ranges[0].Rate = own
			}
			// Some of the exclusions belong to another range of the same address space.
			cfg.Ranges = append(cfg.Ranges, Range{ID: "r2", AddressSpaceID: testSpace, Prefix: cidr("192.0.2.0/24"), Interface: testLink})
			for _, x := range exclude {
				i := rnd.IntN(3)
				if i == 2 {
					cfg.Exclude = append(cfg.Exclude, cidr(x))
				} else {
					cfg.Ranges[i].Exclude = append(cfg.Ranges[i].Exclude, cidr(x))
				}
			}
			excluded := func(a netip.Addr) bool {
				return a == ip("192.0.2.2") || slices.ContainsFunc(exclude, func(p string) bool { return cidr(p).Masked().Contains(a) })
			}

			w := &wire{}
			var there []*arpHost
			for range rnd.IntN(60) {
				there = append(there, &arpHost{
					mac: mac(byte(1 + rnd.IntN(200))), ip: netip.AddrFrom4([4]byte{192, 0, 2, byte(rnd.IntN(256))}),
					delay: time.Duration(rnd.IntN(999)) * time.Millisecond,
				})
			}
			w.arpHosts(there...)
			e := newTestEngine(t, w, cfg)

			// Two sweeps of overlapping ranges and a refresh share the interface.
			stopAt := time.Duration(-1)
			if rnd.IntN(3) == 0 {
				stopAt = time.Duration(rnd.IntN(4000)) * time.Millisecond
				time.AfterFunc(stopAt, func() {
					at := time.Now()
					e.Stop()
					if took := time.Since(at); took > 0 {
						t.Errorf("seed %d: stopping took %v", seed, took)
					}
				})
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 2 {
					_, _ = e.Run(t.Context(), Job{Method: sweepJob.Method, Range: "r2"})
					_, _ = e.Run(t.Context(), Job{Method: refreshJob.Method, Range: "r2"})
				}
			}()
			res, err := e.Run(t.Context(), sweepJob)
			<-done
			if err != nil {
				if stopAt != 0 {
					t.Errorf("seed %d: %v", seed, err)
				}
				return
			}
			s := res.Snapshot

			for _, a := range w.asked() {
				if excluded(a) {
					t.Errorf("seed %d: asked for %v, which is excluded", seed, a)
				}
			}
			rate := cfg.Interfaces[0].Rate
			if err := checkRate(w.sentAt(), rate, limiterBurst(rate), 0); err != nil {
				t.Errorf("seed %d: a rate of %d: %v", seed, rate, err)
			}
			if !s.Header.Complete {
				if stopAt < 0 {
					t.Errorf("seed %d: incomplete, though nothing stopped it: %v", seed, s.Header.Errors)
				}
				wantIncomplete(t, s, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
				return
			}
			var want []string
			for _, h := range there {
				inRange := slices.Contains(slices.Collect(hosts(cfg.Ranges[0].Prefix)), h.ip)
				if inRange && !excluded(h.ip) {
					want = append(want, row(h.ip.String(), h.mac))
				}
			}
			slices.Sort(want)
			got := sweepRows(s)
			slices.Sort(got)
			if want = slices.Compact(want); !slices.Equal(got, want) {
				t.Errorf("seed %d: got\n%s\nwant\n%s", seed, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			skip := newAddrSet(skipped(s)...)
			for a := range hosts(cfg.Ranges[0].Prefix) {
				if skip.contains(a) != excluded(a) {
					t.Errorf("seed %d: skipped says %v about %v", seed, skip.contains(a), a)
				}
			}
		})
		if t.Failed() {
			return
		}
	}
}

func TestStopReturnsWithinASecond(t *testing.T) {
	// Waiting for the rate, waiting for replies, and asking again.
	for _, after := range []time.Duration{time.Nanosecond, time.Millisecond, 500 * time.Millisecond, 1500 * time.Millisecond, 2 * time.Second, 2100 * time.Millisecond} {
		for name, stop := range map[string]func(*Engine, context.CancelFunc){
			"Stop":   func(e *Engine, _ context.CancelFunc) { e.Stop() },
			"Apply":  func(e *Engine, _ context.CancelFunc) { _ = e.Apply(attachedConfig("192.0.2.0/29")) },
			"cancel": func(_ *Engine, cancel context.CancelFunc) { cancel() },
		} {
			t.Run(fmt.Sprintf("%s after %v", name, after), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					w := &wire{}
					h := &arpHost{mac: mac(1), ip: ip("192.0.2.1")}
					w.arpHosts(h)
					e := newTestEngine(t, w, attachedConfig("192.0.2.0/25"))
					mustRun(t, e, sweepJob)
					h.deaf = 100 // so that the sweep asks again at its end
					ctx, cancel := context.WithCancel(t.Context())
					defer cancel()
					var stoppedAt time.Time
					time.AfterFunc(after, func() {
						stoppedAt = time.Now()
						stop(e, cancel)
					})
					res, err := e.Run(ctx, sweepJob)
					if err != nil {
						t.Fatal(err)
					}
					wantIncomplete(t, res.Snapshot, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
					if took := time.Since(stoppedAt); took > 0 {
						t.Errorf("it took %v to stop", took)
					}
					if at := w.sentAt(); at[len(at)-1].After(stoppedAt) {
						t.Error("something was sent after it was stopped")
					}
				})
			})
		}
	}
}

// The same for a network that the eye's host is on. Without a word, a sweep that sends nothing would look fine.
func TestAnAttachedRangeAmongTheHostsOwnContainers(t *testing.T) {
	for network, complete := range map[string]bool{"192.0.2.1/20": false, "192.0.2.9/29": true} {
		t.Run(network, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/28"))
				host := testHost()
				host.links = append(host.links, hostLink{index: 77, name: "br-0123456789ab", kind: "bridge", addrs: cidrs(network)})
				e.host = func() (hostState, error) { return host, nil }
				h := mustRun(t, e, sweepJob).GetHeader()
				if len(h.GetErrors()) != 1 || h.GetErrors()[0].GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE || !strings.Contains(h.GetErrors()[0].GetMessage(), "a network of containers on the eye's own host") {
					t.Errorf("it says %v", h.GetErrors())
				}
				if h.GetComplete() != complete {
					t.Errorf("complete: %v", h.GetComplete())
				}
			})
		})
	}
}
