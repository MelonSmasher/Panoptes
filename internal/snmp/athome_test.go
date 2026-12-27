package snmp

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// sentTo keeps every packet that leaves for a device.
type sentTo struct {
	mu       sync.Mutex
	packets  [][]byte
	sessions int
}

type tapped struct {
	net.Conn
	to *sentTo
}

func (c tapped) Write(b []byte) (int, error) {
	c.to.mu.Lock()
	c.to.packets = append(c.to.packets, bytes.Clone(b))
	c.to.mu.Unlock()
	return c.Conn.Write(b)
}

// tap has the poller of a bench keep what it sends.
func (b *bench) tap() *sentTo {
	s := &sentTo{}
	b.opts.dial = func(d Device) (net.Conn, error) {
		s.mu.Lock()
		s.sessions++
		s.mu.Unlock()
		c, err := b.dial(d)
		return tapped{c, s}, err
	}
	return s
}

func (s *sentTo) dialed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions
}

func (s *sentTo) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.packets)
}

// showing is how many of them have a user name or a community string in them.
func (s *sentTo) showing() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.packets {
		if bytes.Contains(p, []byte("reader")) || bytes.Contains(p, []byte(testCommunity)) || bytes.Contains(p, []byte("the-next-one")) {
			n++
		}
	}
	return n
}

var errAway = errors.New("the eye is in another network than before")

// In another network, not one packet leaves for whoever has a device's address there: not to read it, not for a first look, not for a login
// that's being changed, and not if somebody presses "Test". Once the eye is home again, it goes on at once.
func TestNothingLeavesAbroad(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*Device){
		"SNMPv2c": func(*Device) {},
		"SNMPv3":  func(d *Device) { *d = overV3(*d) },
		"a first look": func(d *Device) {
			*d = overV3(*d)
			d.FirstLook, d.Tied, d.EngineID = true, true, realEngine
		},
		"SNMPv2c, once it has named its engine": func(d *Device) { d.ShownEngineID = realEngine },
		"a new login": func(d *Device) {
			d.Change = &Change{ID: "c1", New: Credentials{Community: NewSecret("the-next-one")}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				b.sharing = true // the question for its engine has a connection of its own
				sent := b.tap()
				b.opts.WhoHasAll = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) { return nil, ErrNotAttached }
				var mu sync.Mutex
				away := true
				b.opts.May = func(_ context.Context, device string, to netip.Addr) error {
					if device != "sw" || to != netip.MustParseAddr("192.0.2.1") {
						t.Errorf("it asks about %s at %v", device, to)
					}
					mu.Lock()
					defer mu.Unlock()
					if away {
						return errAway
					}
					return nil
				}
				d := b.add("sw", "router")
				_, u := testUser()
				b.agents["sw"] = snmptest.New(t, snmptest.Options{Community: testCommunity, Users: []snmptest.User{u}, Contexts: recorded(t, "router"), EngineID: realEngine})
				change(&d)
				b.apply(1, d)
				time.Sleep(24 * time.Hour)
				report, err := b.Test(t.Context(), "sw")
				if err != nil || !strings.Contains(report.Failure.GetMessage(), errAway.Error()) {
					t.Errorf("a test says %v, %v", report.Failure, err)
				}
				if n := sent.count(); n != 0 {
					t.Errorf("%d packets have left", n)
				}
				if sent.dialed() != 0 {
					t.Errorf("%d sessions have begun, though nothing could be sent", sent.dialed())
				}
				h := b.Health()[0]
				if h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_NO_ROUTE {
					t.Errorf("the failure is %v", h.Failure)
				}
				mu.Lock()
				away = false
				mu.Unlock()
				b.Back()
				time.Sleep(3 * time.Second)
				if sent.showing() == 0 {
					t.Error("three seconds after it's back, it hasn't been read")
				}
			})
		})
	}
}

// The eye comes back just while a device is being tried, and that try has still found it away. It's read at once all the same, and not at the next
// try a minute later.
func TestBackDuringATry(t *testing.T) {
	t.Parallel()
	for name, during := range map[string]int{"the first one": 1, "a later one": 5} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				sent := b.tap()
				var mu sync.Mutex
				tries, back := 0, make(chan struct{})
				b.opts.May = func(context.Context, string, netip.Addr) error {
					mu.Lock()
					defer mu.Unlock()
					if tries++; tries > during {
						return nil
					}
					if tries == during {
						b.Back()
						close(back)
					}
					return errAway
				}
				b.apply(1, b.add("sw", "router"))
				<-back
				time.Sleep(3 * time.Second)
				if sent.showing() == 0 {
					t.Error("three seconds after it's back, it hasn't been read")
				}
			})
		})
	}
}

// The network can change after a question was begun: an SNMPv3 session asks for the engine first, and signs only then. So it's looked at once
// more right before a login leaves.
func TestAwayBetweenTheEngineAndTheSignature(t *testing.T) {
	t.Parallel()
	for name, v3 := range map[string]bool{"SNMPv3": true, "SNMPv2c with a named engine": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				b.sharing = true
				sent := b.tap()
				b.opts.May = func(context.Context, string, netip.Addr) error {
					if sent.count() > 0 { // it's moved as soon as something has left
						return errAway
					}
					return nil
				}
				d := b.add("sw", "router")
				_, u := testUser()
				b.agents["sw"] = snmptest.New(t, snmptest.Options{Community: testCommunity, Users: []snmptest.User{u}, Contexts: recorded(t, "router"), EngineID: realEngine})
				if d.ShownEngineID = realEngine; v3 {
					d = overV3(d)
				}
				b.apply(1, d)
				time.Sleep(time.Hour)
				if n := sent.showing(); n != 0 || sent.count() == 0 {
					t.Errorf("%d of %d packets have a login in them", n, sent.count())
				}
			})
		})
	}
}

// Behind a router, nobody sees who has an address. So a community string only goes to a device that has just named the engine that it has
// shown before.
func TestACommunityStringForWhoeverNamesItself(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		engine []byte
		v3     bool
		code   envelopev1.SnapshotErrorCode // unspecified if it's read
	}{
		"the same one": {realEngine, true, 0},
		"another one":  {otherEngineID, true, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE},
		// Then it's off, or somebody has turned SNMPv3 off. It counts as silent.
		"it doesn't say one": {realEngine, false, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				b.sharing = true
				sent := b.tap()
				d := b.add("sw", "router")
				o := snmptest.Options{Community: testCommunity, Contexts: recorded(t, "router"), EngineID: tt.engine}
				if _, u := testUser(); tt.v3 {
					o.Users = []snmptest.User{u}
				}
				b.agents["sw"], d.ShownEngineID = snmptest.New(t, o), realEngine
				b.apply(1, d)
				time.Sleep(time.Hour)
				if (sent.showing() > 0) != (tt.code == 0) {
					t.Errorf("%d packets have the community string in them", sent.showing())
				}
				h := b.Health()[0]
				if h.Failure.GetCode() != tt.code {
					t.Errorf("the failure is %v", h.Failure)
				}
			})
		})
	}
}

// Printers and the like have logins of their own, and those stay at home as well: in a round, and if somebody tests one.
func TestNoLoginOfASingleDeviceLeavesAbroad(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		agent := testSingleAgentV3(t, snmptest.NewView().Set("1.3.6.1.2.1.1.3.0", snmptest.Ticks(1000)), realEngine)
		sent := &sentTo{}
		dial := func(Device) (net.Conn, error) { return tapped{agent.Dial(), sent}, nil }
		var mu sync.Mutex
		away := true
		may := func(_ context.Context, _ string, to netip.Addr) error {
			mu.Lock()
			defer mu.Unlock()
			if away {
				return errAway
			}
			return nil
		}
		p, err := NewSinglePoller(SingleOptions{Guard: noGuard, noStagger: true, Report: func(Result) {}, May: may, dial: dial})
		if err != nil {
			t.Fatal(err)
		}
		defer p.Stop()
		d := testSingleDeviceV3("ups", "g1", enrollv1.SingleDevice_KIND_UPS, realEngine)
		if err := p.Apply(SingleConfig{Version: 1, Devices: []SingleDevice{d}}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Hour)
		report, err := TestSingle(t.Context(), SingleTestOptions{Device: d, Guard: noGuard, May: may, dial: dial})
		if err != nil || !strings.Contains(report.Failure.GetMessage(), errAway.Error()) {
			t.Errorf("a test says %v, %v", report.Failure, err)
		}
		if n := sent.count(); n != 0 {
			t.Errorf("%d packets have left", n)
		}
		mu.Lock()
		away = false
		mu.Unlock()
		time.Sleep(2 * time.Minute)
		if sent.count() == 0 {
			t.Error("two minutes after it's home, it hasn't been read")
		}
	})
}
