package dial

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// opened returns a connection of d that leads to the test, and not to a device.
func opened(t *testing.T, d *Dialer, ip string, gone bool) (ours net.Conn, theirs net.Conn, err error) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	d.slots <- struct{}{}
	d.gate.slots <- struct{}{}
	if gone {
		_ = a.Close()
	}
	ours, err = d.adopt(a, "tcp", netip.AddrPortFrom(netip.MustParseAddr(ip), 80), nil, func() { <-d.gate.slots; <-d.slots })
	return ours, b, err
}

// left checks how many connections the gate still counts.
func left(t *testing.T, d *Dialer, want int) {
	t.Helper()
	d.gate.mu.Lock()
	defer d.gate.mu.Unlock()
	if len(d.gate.conns) != want || len(d.gate.slots) != want || len(d.slots) != want {
		t.Errorf("the gate has %d connections, and %d and %d slots are taken; want %d of each", len(d.gate.conns), len(d.gate.slots), len(d.slots), want)
	}
}

func TestHangingUp(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits}, job("192.0.2.10", "192.0.2.11"))
	excluded, far, err := opened(t, d, "192.0.2.10", false)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := opened(t, d, "192.0.2.11", false)
	if err != nil {
		t.Fatal(err)
	}
	left(t, d, 2)
	reading := make(chan error, 1)
	go func() { _, err := excluded.Read(make([]byte, 1)); reading <- err }()

	limits.Set(Moment()+48*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	select {
	case err := <-reading:
		if err == nil {
			t.Error("the read went on")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the connection to the excluded device is still open")
	}
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the device sees %v, want the end of the connection", err)
	}
	if _, err := excluded.Write([]byte("x")); why(err) != Excluded {
		t.Errorf("writing to it: %v", err)
	}
	if err := other.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
		t.Errorf("the other connection is gone too: %v", err)
	}
	left(t, d, 2) // whoever has it still has to close it
	_ = excluded.Close()
	left(t, d, 1)
	_ = other.Close()
	left(t, d, 0)
}

// Nobody knows any more what the worker may do. What's open ends right away, and nothing new is made until somebody says so again.
func TestForgettingEverythingHangsUp(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits}, job("192.0.2.10"))
	c, far, err := opened(t, d, "192.0.2.10", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := far.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	limits.Forget()
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the device sees %v, want the end of the connection", err)
	}
	_ = c.Close()
	if c, _, err := opened(t, d, "192.0.2.10", false); err == nil {
		t.Errorf("there's a new connection: %v", c)
	}
	left(t, d, 0)
}

// The connection can be gone before whoever asked for it gets it. Then nobody else will close it.
func TestHangingUpTooSoon(t *testing.T) {
	t.Parallel()
	d := dialer(t, Config{Limits: nothingExcluded()}, job("192.0.2.10"))
	for range 3 {
		if c, _, err := opened(t, d, "192.0.2.10", true); err == nil {
			t.Fatalf("got %v, which is closed", c)
		}
	}
	left(t, d, 0)
}

// Somebody can exclude a device while a connection to it is being made. Whoever asked for it doesn't get it.
func TestExcludedRightBeforeItsConnected(t *testing.T) {
	t.Parallel()
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits}, job("192.0.2.10"))
	// This is after the last look before connecting, and there's no connection yet to hang up.
	limits.Set(Moment()+48*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	c, far, err := opened(t, d, "192.0.2.10", false)
	if why(err) != Excluded {
		t.Fatalf("got %v, with the error %v", c, err)
	}
	if _, err := far.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("the device sees %v, want the end of the connection", err)
	}
	left(t, d, 0)
}
