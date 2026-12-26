package snmp

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"
)

// A login goes to the engine that has proved itself, or to another one at whose address only the device's own MAC addresses answer. Whoever
// else is there gets nothing that's signed, whether or not the server knows that two have the address.
func TestTiedToADevice(t *testing.T) {
	t.Parallel()
	port, vlan, stranger := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 9}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x66}
	ofItsAddress := []byte{0x80, 0, 0x7e, 0xd9, 1, 192, 0, 2, 1}
	list := func(m ...net.HardwareAddr) []net.HardwareAddr { return m }
	const other, notOwn = "something else answers at this address now", "isn't one of the device's"
	for name, test := range map[string]struct {
		expected, answers []byte
		own, has          []net.HardwareAddr
		err               error
		first             bool // it's a try
		loose             bool // the server is an older one, or the eye
		says              string
		asked             bool // who has the address
	}{
		"the engine that has proved itself":                  {expected: realEngine, answers: realEngine, own: list(port), has: list(stranger)},
		"it has made up another engine":                      {expected: otherEngineID, answers: realEngine, own: list(port), has: list(port), asked: true},
		"it answers with the MAC address of a VLAN":          {expected: otherEngineID, answers: realEngine, own: list(port, vlan), has: list(vlan), asked: true},
		"a laptop has its address":                           {expected: otherEngineID, answers: realEngine, own: list(port), has: list(stranger), says: notOwn, asked: true},
		"another known one has its address":                  {expected: otherEngineID, answers: realEngine, own: list(port, vlan), has: list(stranger), says: notOwn, asked: true},
		"it's there, and so is a laptop":                     {expected: otherEngineID, answers: realEngine, own: list(port), has: list(port, stranger), says: "two devices have its address, the other one with the MAC address 00:00:5e:00:53:66", asked: true},
		"nobody says who has it":                             {expected: otherEngineID, answers: realEngine, own: list(port), says: "nobody can see", asked: true},
		"it's behind a router":                               {expected: otherEngineID, answers: realEngine, own: list(port), err: ErrNotAttached, says: "If it was replaced, say so on its page", asked: true},
		"no eye has ever seen its MAC address":               {expected: otherEngineID, answers: realEngine, has: list(port), says: notOwn, asked: true},
		"an ID that's made from its address":                 {expected: ofItsAddress, answers: ofItsAddress, own: list(port), has: list(port), asked: true},
		"such an ID, and another one has the address":        {expected: ofItsAddress, answers: ofItsAddress, own: list(port), has: list(stranger), says: notOwn, asked: true},
		"such an ID, and it's behind a router":               {expected: ofItsAddress, answers: ofItsAddress, own: list(port), err: ErrNotAttached, asked: true},
		"such an ID, and no eye has seen its MAC address":    {expected: ofItsAddress, answers: ofItsAddress, has: list(port), asked: true},
		"such an ID, nobody has seen it, and two are there":  {expected: ofItsAddress, answers: ofItsAddress, has: list(port, stranger), says: "two devices have its address (00:00:5e:00:53:01, 00:00:5e:00:53:66)", asked: true},
		"such an ID, nobody has seen it, and it has another": {expected: ofItsAddress, answers: realEngine, has: list(port), says: notOwn, asked: true},
		"it has never signed":                                {answers: realEngine, has: list(port), asked: true},
		"it has never signed, and two are there":             {answers: realEngine, has: list(port, stranger), says: "two devices have its address", asked: true},
		"it has never signed, and it's the approved one":     {answers: realEngine, own: list(port), has: list(port), asked: true},
		"it has never signed, and another one is there":      {answers: realEngine, own: list(port), has: list(stranger), says: notOwn, asked: true},
		"it has never signed, and both are its own":          {answers: realEngine, own: list(port, vlan), has: list(port, vlan), asked: true},
		"it has never signed, and one of two is its own":     {answers: realEngine, own: list(port), has: list(port, stranger), says: "two devices have its address (00:00:5e:00:53:01, 00:00:5e:00:53:66)", asked: true},
		"it has never signed, and nobody says it's there":    {answers: realEngine, own: list(port), says: "nobody says who has its address", asked: true},
		// Its record is a new one, so nothing of what was known before is in there.
		"deleted and added again while two are there":       {answers: realEngine, has: list(port, stranger), says: "two devices have its address", asked: true},
		"it has never signed, and it's behind a router":     {answers: realEngine, err: ErrNotAttached, asked: true},
		"it has never signed, and nobody can look":          {answers: realEngine, err: errors.New("no permission"), says: "nobody can see whether only one", asked: true},
		"a try, and nobody can look":                        {expected: realEngine, answers: realEngine, first: true, err: errors.New("no permission"), says: "nobody can see whether only one", asked: true},
		"a try":                                             {expected: realEngine, answers: realEngine, first: true, has: list(stranger), asked: true},
		"a try while two are there":                         {expected: realEngine, answers: realEngine, first: true, has: list(port, stranger), says: "two devices have its address", asked: true},
		"a try behind a router":                             {expected: realEngine, answers: realEngine, first: true, err: ErrNotAttached, asked: true},
		"a try that another engine answers now":             {expected: otherEngineID, answers: realEngine, first: true, has: list(port), says: other, asked: true},
		"without that, any engine will do if none is known": {answers: realEngine, has: list(port, stranger), loose: true},
		"without that, only the one that's named":           {expected: otherEngineID, answers: realEngine, own: list(port), has: list(port), says: other, loose: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				b := newBench(t, 1)
				var asked atomic.Int32
				b.opts.WhoHasAll = func(_ context.Context, ip netip.Addr) ([]net.HardwareAddr, error) {
					if asked.Add(1); ip != netip.MustParseAddr("192.0.2.1") {
						t.Errorf("it looks for %v", ip)
					}
					time.Sleep(1200 * time.Millisecond) // it's how long collect.WhoHasAll takes
					return test.has, test.err
				}
				d := overV3(b.add("sw", "router"))
				_, u := testUser()
				b.agents["sw"] = snmptest.New(t, snmptest.Options{Users: []snmptest.User{u}, Contexts: recorded(t, "router"), EngineID: test.answers})
				d.EngineID, d.OwnMACs, d.Tied = test.expected, test.own, !test.loose
				d.FirstLook = test.first
				b.apply(1, d)
				time.Sleep(10 * time.Second)
				h := b.Health()[0]
				signed := 0
				for _, r := range b.agents["sw"].Requests() {
					if r.User != "" {
						signed++
					}
				}
				if (signed > 0) != (test.says == "") {
					t.Errorf("%d messages were signed", signed)
				}
				if msg := h.Failure.GetMessage(); !strings.Contains(msg, test.says) || test.says == "" && h.Failure != nil {
					t.Errorf("it says %q, want %q", msg, test.says)
				}
				if test.says != "" && h.Failure.GetCode() != envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE {
					t.Errorf("the failure is %v", h.Failure)
				}
				if (asked.Load() > 0) != test.asked {
					t.Errorf("it was asked %d times who has the address", asked.Load())
				}
				if report, err := b.Test(t.Context(), "sw"); err != nil || (report.Failure == nil) != (test.says == "") {
					t.Errorf("a test by hand says %v, %v", report.Failure, err)
				}
			})
		})
	}
}

// Whoever is no longer to be read gets nothing, not even while it's being asked who has the address.
func TestNothingAfterTheEnd(t *testing.T) {
	t.Parallel()
	for name, device := range map[string]Device{"known": {EngineID: realEngine, Tied: true}, "never signed": {Tied: true}, "a try": {EngineID: realEngine, Tied: true, FirstLook: true}} {
		ctx, stop := context.WithCancel(t.Context())
		d := &polled{poller: &Poller{opts: Options{WhoHasAll: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) { stop(); return nil, ErrNotAttached }}}}
		if err := d.itsOwn(ctx, &device)(realEngine); err == nil {
			t.Errorf("%s: it's sent the login", name)
		}
	}
}

// A stranger had the device's address, and has left. Nobody has refused anything, so the device is read again within minutes, and not after an
// hour, however long the stranger was there.
func TestATiedDeviceComesBack(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		own, stranger := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 0x66}
		var has atomic.Pointer[net.HardwareAddr]
		has.Store(&stranger)
		b := newBench(t, 1)
		b.opts.WhoHasAll = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) {
			return []net.HardwareAddr{*has.Load()}, nil
		}
		d := overV3(b.add("sw", "router"))
		b.agents["sw"] = engineAgent(t)
		d.EngineID, d.OwnMACs, d.Tied = otherEngineID, []net.HardwareAddr{own}, true
		b.apply(1, d)
		time.Sleep(24 * time.Hour)
		if h := b.Health()[0]; h.Failure == nil {
			t.Fatal("a stranger is read")
		}
		has.Store(&own)
		time.Sleep(lastRetry + time.Minute)
		if h := b.Health()[0]; h.Failure != nil {
			t.Errorf("half an hour after it's back: %v", h.Failure)
		}
	})
}

// An access point makes up another engine ID whenever it starts. Its login follows it, and the config that names the new one doesn't cut off
// what's being read. Only what takes something away does.
func TestAnotherEngineWithoutABreak(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		own, other := net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 1}, net.HardwareAddr{0, 0, 0x5e, 0, 0x53, 2}
		b := newBench(t, 1)
		b.opts.WhoHasAll = func(context.Context, netip.Addr) ([]net.HardwareAddr, error) { return []net.HardwareAddr{own}, nil }
		d := overV3(b.add("sw", "router"))
		b.agents["sw"] = engineAgent(t)
		d.EngineID, d.OwnMACs, d.Tied = otherEngineID, []net.HardwareAddr{own}, true
		b.apply(1, d)
		time.Sleep(time.Minute)
		reads := func() *polled {
			b.Poller.mu.Lock()
			defer b.Poller.mu.Unlock()
			return b.devices["sw"]
		}
		if h := b.Health()[0]; h.Failure != nil {
			t.Errorf("it isn't read: %v", h.Failure)
		}
		for n, step := range []struct {
			change func()
			stays  bool
		}{
			{func() { d.EngineID = realEngine }, true},
			{func() { d.OwnMACs = []net.HardwareAddr{own, other} }, true},
			{func() { d.OwnMACs = []net.HardwareAddr{own} }, false},
			{func() { d.Address = netip.AddrPortFrom(d.Address.Addr(), 1161) }, false},
		} {
			before := reads()
			step.change()
			b.apply(uint64(n+2), d)
			if (reads() == before) != step.stays {
				t.Errorf("change %d: it's read on without a break: %v", n+1, !step.stays)
			}
		}
	})
}

// After a power cut, 200 access points start with an engine of their own making each. Nobody's reading is cut off by the config that says so.
func TestManyRestartWithoutABreak(t *testing.T) {
	t.Parallel()
	off := make(chan struct{}) // until then, each waits for its connection, and nothing has gone wrong with it
	p, err := NewPoller(Options{
		Guard: noGuard, Report: func(Result) {},
		WhoHasAll: func(context.Context, netip.Addr) ([]net.HardwareAddr, error) { return nil, errors.New("nobody looks") },
		dial:      func(Device) (net.Conn, error) { <-off; return nil, errors.New("off") },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	defer close(off)
	config := func(version uint64, engine string) Config {
		cfg := Config{Version: version}
		for n := range 200 {
			d := overV3(testDevice())
			d.ID, d.Tied, d.EngineID, d.OwnMACs = fmt.Sprint("ap-", n), true, fmt.Appendf(nil, "\x80\x00\x7e\xd9\x04%s-%d", engine, n), []net.HardwareAddr{{0, 0, 0x5e, 0, 0x10, byte(n)}}
			cfg.Devices = append(cfg.Devices, d)
		}
		return cfg
	}
	if err := p.Apply(config(1, "before")); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	was := maps.Clone(p.devices)
	p.mu.Unlock()
	if err := p.Apply(config(2, "after")); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cut := 0
	for id, d := range p.devices {
		if was[id] != d {
			cut++
		}
	}
	if cut > 0 {
		t.Errorf("%d of %d were cut off", cut, len(was))
	}
}
