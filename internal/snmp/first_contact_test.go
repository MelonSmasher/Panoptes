package snmp

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// Somebody adds a device while two have its address. Nobody has proved anything there yet, so whichever answers first would
// get the login. An attached eye asks who has the address before that, and while two answer, nothing that's signed goes out.
// This looks at what the eye sends, because the config has the login in any case.
func TestFirstContactWhileTwoAnswer(t *testing.T) {
	t.Parallel()
	one, other := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
	both := []net.HardwareAddr{one, other}
	for name, test := range map[string]struct {
		change func(*Device)
		has    []net.HardwareAddr
		err    error
		goes   bool // whether anything signed may go out
	}{
		"only one answers":                        {has: both[:1], goes: true},
		"two answer":                              {has: both},
		"two answer, and it's a try":              {has: both, change: func(d *Device) { d.FirstLook, d.EngineID = true, agentsEngine }},
		"two answer, and its engine has signed":   {has: both, change: func(d *Device) { d.EngineID = agentsEngine }, goes: true},
		"nobody can see who, as behind a router":  {err: ErrNotAttached, goes: true},
		"nobody can see who, and the engine's it": {err: ErrNotAttached, change: func(d *Device) { d.EngineID = agentsEngine }, goes: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				b.sharing = true // a test by hand has one of its own
				wire := &taps{}
				var mu sync.Mutex
				has := test.has
				b.opts.WhoHasAll = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
					mu.Lock()
					defer mu.Unlock()
					return has, test.err
				}
				b.opts.dial = wire.around(b.dial)
				d := overV3(b.add("sw", "router"))
				d.Tied = true
				if test.change != nil {
					test.change(&d)
				}
				b.apply(1, d)
				time.Sleep(3 * time.Hour)
				if n := wire.signed(t); n > 0 != test.goes {
					t.Errorf("%d signed messages have left the eye", n)
				}
				if test.goes {
					return
				}
				if b.Health()[0].Failure.GetMessage() == "" {
					t.Error("nobody is told why it isn't read")
				}
				if !d.FirstLook {
					// Somebody who presses "test" doesn't get around it either.
					if _, err := b.Test(t.Context(), "sw"); err != nil {
						t.Error(err)
					}
					if n := wire.signed(t); n > 0 {
						t.Errorf("a test by hand has sent %d signed messages", n)
					}
				}
				mu.Lock()
				has = both[:1]
				mu.Unlock()
				time.Sleep(lastRetry + time.Minute)
				if !d.FirstLook && wire.signed(t) == 0 {
					t.Error("the other one has gone, and it still isn't read")
				}
			})
		})
	}
}

// taps are all connections of a poller.
type taps struct {
	mu  sync.Mutex
	all []*tap
}

func (w *taps) around(dial dialer) dialer {
	return func(d Device) (net.Conn, error) {
		c, err := dial(d)
		if err != nil {
			return nil, err
		}
		w.mu.Lock()
		defer w.mu.Unlock()
		w.all = append(w.all, &tap{Conn: c})
		return w.all[len(w.all)-1], nil
	}
}

// signed is how many signed messages have left so far.
func (w *taps) signed(t *testing.T) (n int) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, c := range w.all {
		n += len(c.signedFor(t))
	}
	return n
}
