package snmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A community string is only for the device that it was approved for. Whoever has its address gets it otherwise.
func TestOnlyForTheApprovedDevice(t *testing.T) {
	t.Parallel()
	approved, laptop := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
	for name, test := range map[string]struct {
		has  []net.HardwareAddr
		err  error
		says string // or "" if it's read
	}{
		"it's there":                 {has: []net.HardwareAddr{approved}},
		"a laptop has its address":   {has: []net.HardwareAddr{laptop}, says: "belongs to another device now"},
		"both answer":                {has: []net.HardwareAddr{approved, laptop}, says: "belongs to another device now, or to two at once"},
		"nobody answers":             {says: "nobody has the device's address right now"},
		"the host can't see who has": {err: errors.New("not attached"), says: "can't see who has the address"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				b.opts.WhoHas = func(_ context.Context, ip netip.Addr) ([]net.HardwareAddr, error) {
					if ip != netip.MustParseAddr("192.0.2.1") {
						t.Errorf("it looks for %v", ip)
					}
					return test.has, test.err
				}
				d := b.add("sw", "router")
				d.MAC = approved
				b.apply(1, d)
				time.Sleep(time.Second)
				h := b.Health()[0]
				if sent := len(b.agents["sw"].Requests()); test.says == "" != (sent > 0) {
					t.Errorf("it was asked %d times", sent)
				}
				if msg := h.Failure.GetMessage(); !strings.Contains(msg, test.says) || test.says == "" && h.Failure != nil {
					t.Errorf("it says %q, want %q", msg, test.says)
				}
				// A test by hand doesn't get around it either.
				if report, err := b.Test(t.Context(), "sw"); err != nil || (report.Failure == nil) != (test.says == "") {
					t.Errorf("a test says %v, %v", report.Failure, err)
				}
			})
		})
	}
}

// The address can go to somebody else while the device is being read, and come back.
func TestApprovedDeviceGoesAway(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		approved, laptop := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
		b := newBench(t, 1)
		var mu sync.Mutex
		has := approved
		b.opts.WhoHas = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
			mu.Lock()
			defer mu.Unlock()
			return []net.HardwareAddr{has}, nil
		}
		give := func(to net.HardwareAddr) {
			mu.Lock()
			defer mu.Unlock()
			has = to
		}
		d := b.add("sw", "router")
		d.MAC = approved
		b.apply(1, d)
		time.Sleep(time.Minute)
		give(laptop)
		time.Sleep(lookAgain)
		before := len(b.agents["sw"].Requests())
		time.Sleep(2 * time.Hour)
		if after := len(b.agents["sw"].Requests()); before == 0 || after != before {
			t.Errorf("it was asked %d times before, and %d times once a laptop had its address", before, after-before)
		}
		give(approved)
		time.Sleep(lastRetryRefused + time.Minute)
		if after := len(b.agents["sw"].Requests()); after == before {
			t.Error("it isn't read any more, although it's back")
		}
	})
}

// Without a way to look, nothing goes out.
func TestApprovedDeviceWithoutALook(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		d := b.add("sw", "router")
		d.MAC = net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}
		b.apply(1, d)
		time.Sleep(time.Hour)
		if n := len(b.agents["sw"].Requests()); n != 0 {
			t.Errorf("it was asked %d times", n)
		}
	})
}

// A stack or failover pair can have several approved MACs; any of them may answer, while a stranger is refused with its MAC named.
func TestSeveralApprovedMACsForAStackOrPair(t *testing.T) {
	t.Parallel()
	member1 := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}
	member2 := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
	stranger := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 9}
	synctest.Test(t, func(t *testing.T) {
		b := newBench(t, 1)
		var mu sync.Mutex
		has := []net.HardwareAddr{member2}
		b.opts.WhoHas = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
			mu.Lock()
			defer mu.Unlock()
			return has, nil
		}
		d := b.add("sw", "router")
		d.MACs = []net.HardwareAddr{member1, member2}
		b.apply(1, d)
		time.Sleep(time.Second)
		if n := len(b.agents["sw"].Requests()); n == 0 {
			t.Fatal("second approved MAC was not polled")
		}
		mu.Lock()
		has = []net.HardwareAddr{stranger}
		mu.Unlock()
		time.Sleep(lookAgain + time.Second)
		report, err := b.Test(t.Context(), "sw")
		if err != nil || report.Failure == nil || !strings.Contains(report.Failure.GetMessage(), stranger.String()) {
			t.Errorf("stranger report = %v (%v), want failure naming %s", report.Failure, err, stranger)
		}
	})
}
