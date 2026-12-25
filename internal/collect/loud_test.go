package collect

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"
	"testing/synctest"
	"time"
)

// eventsFrom counts events by the MAC that sent the frame.
func eventsFrom(events []Event) map[macAddr]int {
	n := map[macAddr]int{}
	for _, e := range events {
		if a := e.Event.GetArp(); a != nil {
			n[macAddr(a.SenderMac)]++
		} else {
			n[macAddr(e.Event.GetSource().GetMac())]++
		}
	}
	return n
}

// news is something that a device hasn't said before.
func news(m macAddr, n int) []byte {
	return appendARP(nil, m, broadcastMAC, arpPacket{op: arpRequest, senderMAC: m, senderIP: ip("192.0.2.9"), targetIP: ip(fmt.Sprintf("192.0.%d.%d", n>>8&0xff, n&0xff))})
}

// A device that floods the link leaves room for its neighbors.
func TestOneLoudDeviceDoesNotDrownTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP, onMDNS)
		defer e.Stop()
		loud, quiet := mac(66), 0
		const seconds = 30
		for s := range seconds {
			for i := range 1000 {
				w.deliver(time.Duration(s)*time.Second+time.Duration(i)*time.Millisecond, news(loud, s*1000+i))
			}
			for i := range 100 {
				quiet++
				at := time.Duration(s)*time.Second + time.Duration(i)*10*time.Millisecond + 500*time.Microsecond
				w.deliver(at, arpClaim(macAddr{2, 0, 0, 1, byte(quiet >> 8), byte(quiet)}, "192.0.2.77"))
			}
		}
		time.Sleep(seconds * time.Second)
		synctest.Wait()
		got := eventsFrom(w.taken())
		fromLoud := got[loud]
		delete(got, loud)
		if most := macBurst + macEvents*seconds; fromLoud > most || fromLoud < macEvents*seconds {
			t.Errorf("%d events from the loud one, and at most %d are right", fromLoud, most)
		}
		// Until its burst is used up, it takes some of what the interface can report.
		if len(got) < quiet-2*maxEvents {
			t.Errorf("%d of %d neighbors were heard", len(got), quiet)
		}
		h := e.Health().Listeners[0]
		if h.TooLoud == 0 || h.Loudest != loud.String() || h.LoudestLost > h.TooLoud || h.TooLoud+h.OverLimit+h.Events != uint64(seconds*1000+quiet) {
			t.Errorf("health %+v", h)
		}

		// Once it has kept quiet for a while, it's a device like any other.
		time.Sleep(time.Minute)
		w.hears(news(loud, 0))
		if got := w.taken(); len(got) != 1 {
			t.Errorf("a minute later, %d events", len(got))
		}
	})
}

// A reflector sends the answers of all its hosts on from its own MAC. So does a DHCP relay.
func TestThoseWhoSpeakForOthersAreHeard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onMDNS, onDHCP)
		defer e.Stop()
		for i := range 300 {
			// Within three seconds, as after a question.
			w.deliver(time.Duration(i)*10*time.Millisecond, udpFrame(mac(1), "192.0.2.1:5353", "224.0.0.251:5353",
				mdnsPacket(true, fmt.Sprintf("host-%d.local. 120 A 192.0.2.%d", i, i%250+1))))
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if got := w.taken(); len(got) != 300 {
			t.Errorf("%d of 300 hosts were heard through the reflector", len(got))
		}
		time.Sleep(time.Minute)
		for i := range 600 { // a new client ten times a second, for a minute
			frame := dhcpDiscover(macAddr{2, 0, 0, 2, byte(i >> 8), byte(i)})
			copy(frame[6:12], []byte{2, 0, 0, 0, 0, 1})
			w.deliver(time.Duration(i)*100*time.Millisecond, frame)
		}
		time.Sleep(61 * time.Second)
		synctest.Wait()
		if got := w.taken(); len(got) != 600 {
			t.Errorf("%d of 600 clients were heard through the relay", len(got))
		}
		if h := e.Health().Listeners[0]; h.TooLoud+h.OverLimit > 0 || h.Loudest != "" {
			t.Errorf("health %+v", h)
		}
	})
}

// What was dropped is still news when it comes again.
func TestADroppedEventIsNoRepeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &wire{}
		e := listenEngine(t, w, onARP)
		defer e.Stop()
		for i := range 5 * macBurst { // more than the MAC gets in this time
			w.deliver(time.Duration(i)*6*time.Millisecond, news(mac(9), i))
		}
		time.Sleep(12 * time.Second)
		synctest.Wait()
		w.taken()
		var dropped []byte
		for i := range 5 { // one of them may still get through
			dropped = news(mac(9), 5*macBurst+i)
			w.taken()
			w.hears(dropped)
		}
		if len(w.taken()) > 0 {
			t.Fatal("it wasn't dropped")
		}
		time.Sleep(2 * time.Second)
		w.hears(dropped)
		if got := w.taken(); len(got) != 1 {
			t.Errorf("when it comes again, it makes %d events", len(got))
		}
	})
}

// In any stretch of time, a MAC that's followed gets its burst and its rate at most. The table
// stays small, whatever MACs come.
func TestPropertyLimitPerMAC(t *testing.T) {
	for seed := range seeds(t, 100) {
		r := rand.New(rand.NewPCG(seed, 1))
		s := newSources()
		now := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
		devices := 1 + r.IntN(20)
		allowed := map[macAddr][]time.Time{}
		for range 20_000 {
			now = now.Add(time.Duration(r.Int64N(int64([]time.Duration{time.Millisecond, 20 * time.Millisecond, time.Second}[min(r.IntN(200), 2)]))))
			if r.IntN(3) == 0 { // someone makes them up
				s.allow(macAddr{6, byte(r.IntN(256)), byte(r.IntN(256)), byte(r.IntN(256)), 0, 0}, now, 1)
			}
			m := mac(byte(r.IntN(devices)))
			followed := s.by[m] != nil || len(s.by) < maxSources
			if ok, _ := s.allow(m, now, 1); ok && followed {
				allowed[m] = append(allowed[m], now)
			}
			if len(s.by) > maxSources {
				t.Fatalf("seed %d: %d MACs are followed", seed, len(s.by))
			}
		}
		for m, at := range allowed {
			// The n-th event may come once the burst and what has been added since any earlier one
			// cover it. least is what the best start of a stretch has going for it.
			least := math.Inf(1)
			for n, when := range at {
				used := float64(n) - when.Sub(at[0]).Seconds()*macEvents
				least = min(least, used)
				if got := used - least + 1; got > macBurst+0.001 {
					t.Fatalf("seed %d: %v got %.1f events more than its rate allows, at event %d", seed, m, got, n)
				}
			}
		}
	}
}
