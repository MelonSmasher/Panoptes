package outbound

import (
	"context"
	"errors"
	"net"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// What only has business on a few ports doesn't get to any other, unless the host's settings allow the destination.
func TestDialOnly(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dns := names{"dc.example": to("127.0.0.1"), "far.example": to("192.0.2.1")}
	address := net.JoinHostPort("dc.example", port(t, ln.Addr().String()))
	allowed := guard(t, Config{Resolver: dns, Allow: allow(t, "127.0.0.1")})
	c, err := allowed.DialOnly(t.Context(), address, 636)
	if err != nil {
		t.Fatalf("a port that the host allows: %v", err)
	}
	_ = c.Close()
	var blocked *BlockedError
	for _, one := range []string{"far.example:22", "192.0.2.1:3389", "[2001:db8::1]:22"} {
		began := time.Now()
		if _, err := guard(t, Config{Resolver: dns}).DialOnly(t.Context(), one, 636, 389); !errors.As(err, &blocked) || time.Since(began) > time.Second {
			t.Errorf("%s: %v after %s", one, err, time.Since(began))
		}
	}
	// The right port is no excuse for the wrong place.
	number, _ := strconv.ParseUint(port(t, ln.Addr().String()), 10, 16)
	if _, err := guard(t, Config{Resolver: dns}).DialOnly(t.Context(), address, uint16(number)); !errors.As(err, &blocked) {
		t.Errorf("this host: %v", err)
	}
}

// swallows listens at an address, and lets every connection hang: nobody takes them, and the queue is full.
func swallows(t *testing.T, address [4]byte, port int) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: address, Port: port}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	for range 10 {
		c, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(t.Context(), "tcp", net.JoinHostPort(net.IP(address[:]).String(), strconv.Itoa(port)))
		if err != nil {
			return // now it's full
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	t.Fatal("it takes any number of connections")
}

// A server can have an address that's dead, and one that's alive. The dead one mustn't use up all the time there is.
func TestADeadAddressFirst(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	where := port(t, ln.Addr().String())
	number, _ := strconv.Atoi(where)
	swallows(t, [4]byte{127, 0, 0, 2}, number)
	g := guard(t, Config{Resolver: names{"dc.example": to("127.0.0.2 127.0.0.1")}, Allow: allow(t, "127.0.0.0/8")})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	began := time.Now()
	c, err := g.DialContext(ctx, "tcp", net.JoinHostPort("dc.example", where))
	if err != nil {
		t.Fatalf("after %s: %v", time.Since(began), err)
	}
	defer func() { _ = c.Close() }()
	if c.RemoteAddr().String() != ln.Addr().String() || time.Since(began) < 500*time.Millisecond {
		t.Errorf("it's %s after %s", c.RemoteAddr(), time.Since(began))
	}
}
