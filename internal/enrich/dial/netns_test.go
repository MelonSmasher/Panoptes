//go:build netns

package dial

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/netnstest"
)

// The worker is in the test's own namespace, at 192.0.2.1. Everything it connects to is in
// another one, behind a cable.
func lan(t *testing.T, addrs ...string) (far *netnstest.NS) {
	t.Helper()
	near, far := netnstest.Current(t), netnstest.New(t)
	near.Run(t, "ip", "link", "set", "lo", "up")
	netnstest.Join(t, near, "eth0", far, "lan0")
	near.AddAddr(t, "eth0", "192.0.2.1/24")
	near.AddAddr(t, "eth0", "2001:db8::1/64")
	for _, a := range addrs {
		far.AddAddr(t, "lan0", a)
	}
	ready(t, near, "eth0")
	ready(t, far, "lan0")
	return far
}

// ready waits for an interface that was just switched on. Until the kernel has noticed that
// there's a carrier, it drops what's sent.
func ready(t *testing.T, ns *netnstest.NS, iface string) {
	t.Helper()
	for range 500 {
		if strings.Contains(ns.Run(t, "ip", "-o", "link", "show", iface), "state UP") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s didn't come up", iface)
}

// serve accepts connections on an address, counts them, and hands them to f.
func serve(t *testing.T, ns *netnstest.NS, address string, f func(net.Conn)) *atomic.Int32 {
	t.Helper()
	var l net.Listener
	ns.Do(t, func() {
		var err error
		if l, err = new(net.ListenConfig).Listen(t.Context(), "tcp", address); err != nil {
			t.Fatal(err)
		}
	})
	var n atomic.Int32
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				if f != nil {
					f(c)
				}
			})
		}
	})
	t.Cleanup(func() { _ = l.Close(); wg.Wait() })
	return &n
}

func to(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestNetnsWhatPortsSay(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24", "2001:db8::10/64")
	far.Run(t, "nft", `add table inet fw; add chain inet fw in { type filter hook input priority 0; };
		add rule inet fw in tcp dport 81 drop; add rule inet fw in udp dport 81 drop;
		add rule inet fw in tcp dport 82 reject with icmpx type port-unreachable;
		add rule inet fw in tcp dport 83 reject with icmpx type admin-prohibited`)
	serve(t, far, "192.0.2.10:80", nil)
	serve(t, far, "[2001:db8::10]:80", nil)
	d := dialer(t, Config{}, job("192.0.2.10", "2001:db8::10", "192.0.2.77"))
	for _, c := range []struct {
		to   string
		want error
	}{
		{"192.0.2.10:80", nil}, {"[2001:db8::10]:80", nil},
		{"192.0.2.10:79", ErrClosed}, {"[2001:db8::10]:79", ErrClosed},
		{"192.0.2.10:81", ErrSilent}, {"[2001:db8::10]:81", ErrSilent},
		{"192.0.2.10:82", ErrClosed},                                   // the host itself says so
		{"192.0.2.10:83", ErrSilent}, {"[2001:db8::10]:83", ErrSilent}, // it says that it isn't allowed, as firewalld does
		{"192.0.2.77:80", ErrSilent}, // nobody's there
	} {
		conn, err := d.TCP(t.Context(), to(c.to))
		if !errors.Is(err, c.want) {
			t.Errorf("TCP to %s: %v, want %v", c.to, err, c.want)
		}
		if err == nil {
			_ = conn.Close()
		}
	}

	var echo net.PacketConn
	far.Do(t, func() {
		var err error
		if echo, err = new(net.ListenConfig).ListenPacket(t.Context(), "udp", "192.0.2.10:53"); err != nil {
			t.Fatal(err)
		}
	})
	defer func() { _ = echo.Close() }()
	go func() {
		b := make([]byte, 100)
		for {
			n, from, err := echo.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = echo.WriteTo(b[:n], from)
		}
	}()
	for _, c := range []struct {
		to   string
		want error
	}{{"192.0.2.10:53", nil}, {"192.0.2.10:54", ErrClosed}, {"[2001:db8::10]:54", ErrClosed}, {"192.0.2.10:81", context.DeadlineExceeded}} {
		conn, err := d.UDP(t.Context(), to(c.to))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		if _, err := conn.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		_, err = conn.Read(make([]byte, 10))
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			err = context.DeadlineExceeded
		}
		if !errors.Is(err, c.want) {
			t.Errorf("UDP to %s: %v, want %v", c.to, err, c.want)
		}
		_ = conn.Close()
	}
}

// A job that runs out of time says nothing about the ports that it was busy with. The socket and
// the context have the same deadline then, and either can be first.
func TestNetnsOutOfTimeIsNotSilent(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24")
	far.Run(t, "nft", `add table inet fw; add chain inet fw in { type filter hook input priority 0; };
		add rule inet fw in tcp dport 81 drop`)
	d := dialer(t, Config{}, job("192.0.2.10"))
	var wg sync.WaitGroup
	var cut, silent atomic.Int32
	for range 50 {
		wg.Go(func() {
			for range 10 {
				ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
				conn, err := d.TCP(ctx, to("192.0.2.10:81"))
				cancel()
				switch {
				case err == nil:
					_ = conn.Close()
					t.Error("it connected")
				case errors.Is(err, ErrSilent):
					silent.Add(1)
				case errors.Is(err, context.DeadlineExceeded):
					cut.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if silent.Load() > 0 || cut.Load() == 0 {
		t.Errorf("%d were called silent, and %d cut short", silent.Load(), cut.Load())
	}
}

// A firewall on the way can say that a port is unreachable. That isn't the host closing it.
func TestNetnsRoutes(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near := netnstest.Current(t)
	router := lan(t, "192.0.2.254/24")
	near.Run(t, "ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.254")
	near.Run(t, "ip", "route", "add", "unreachable", "198.51.100.77/32")
	near.Run(t, "ip", "route", "add", "prohibit", "198.51.100.78/32")
	near.Run(t, "ip", "route", "add", "2001:db8:1::/64", "via", "2001:db8::254")
	d := dialer(t, Config{}, job("192.0.2.254", "192.0.2.10", "198.51.100.10", "198.51.100.77", "198.51.100.78", "203.0.113.77", "2001:db8::10", "2001:db8:1::10", "2001:db8:1::11", "2001:db8:2::10"))
	for ip, want := range map[string]error{
		"192.0.2.254": nil, "192.0.2.10": nil, "2001:db8::10": nil, // whether or not anybody is there
		"198.51.100.10": nil, "2001:db8:1::10": nil, // the router doesn't know the way, but only it knows that
		"198.51.100.77": ErrNoRoute, "198.51.100.78": ErrNoRoute, "203.0.113.77": ErrNoRoute, "2001:db8:2::10": ErrNoRoute,
	} {
		if err := d.Route(t.Context(), netip.MustParseAddr(ip)); !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", ip, err, want)
		}
	}
	if err := d.Route(t.Context(), netip.MustParseAddr("192.0.2.99")); why(err) != NotATarget {
		t.Errorf("an address that isn't a target: %v", err)
	}

	// A router that says it can't get there isn't the host, and it's no problem of the worker's.
	router.AddAddr(t, "lan0", "2001:db8::254/64")
	ready(t, router, "lan0")
	router.Run(t, "nft", `add table inet fw; add chain inet fw arriving { type filter hook prerouting priority 0; };
		add rule inet fw arriving ip daddr 198.51.100.10 reject with icmp type net-unreachable;
		add rule inet fw arriving ip6 daddr 2001:db8:1::10 reject with icmpv6 type no-route;
		add rule inet fw arriving ip6 daddr 2001:db8:1::11 reject with icmpv6 type admin-prohibited`)
	for _, address := range []string{"198.51.100.10:80", "[2001:db8:1::10]:80", "[2001:db8:1::11]:80"} {
		if _, err := d.TCP(t.Context(), to(address)); !errors.Is(err, ErrSilent) {
			t.Errorf("TCP to %s: %v, want ErrSilent", address, err)
		}
		conn, err := d.UDP(t.Context(), to(address))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = conn.Write([]byte("hi"))
		if _, err := conn.Read(make([]byte, 10)); !errors.Is(err, ErrSilent) {
			t.Errorf("UDP to %s: %v, want ErrSilent", address, err)
		}
		_ = conn.Close()
	}
}

// Some servers take every connection and reset it at once, such as those that only let certain
// addresses in. That can happen before anybody here has seen that it was open.
func TestNetnsResetAtOnce(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24")
	serve(t, far, "192.0.2.10:80", func(c net.Conn) { _ = c.(*net.TCPConn).SetLinger(0) })
	d := dialer(t, Config{}, job("192.0.2.10"))
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 25 {
				conn, err := d.TCP(t.Context(), to("192.0.2.10:80"))
				if err == nil {
					_ = conn.Close()
				} else if !errors.Is(err, ErrReset) {
					t.Errorf("got %v, want a connection or ErrReset", err)
				}
			}
		})
	}
	wg.Wait()
}

func TestNetnsFirewallOnTheWay(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	router := lan(t, "192.0.2.254/24")
	host := netnstest.New(t)
	netnstest.Join(t, router, "in0", host, "eth0")
	router.AddAddr(t, "in0", "198.51.100.1/24")
	host.AddAddr(t, "eth0", "198.51.100.10/24")
	ready(t, router, "in0")
	ready(t, host, "eth0")
	host.Run(t, "ip", "route", "add", "default", "via", "198.51.100.1")
	netnstest.Current(t).Run(t, "ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.254")
	serve(t, host, "198.51.100.10:80", nil)
	router.Run(t, "nft", `add table ip fw; add chain ip fw passing { type filter hook forward priority 0; };
		add rule ip fw passing meta l4proto { tcp, udp } th dport 81 reject with icmp type port-unreachable`)
	d := dialer(t, Config{}, job("198.51.100.10"))
	for port, want := range map[uint16]error{80: nil, 79: ErrClosed, 81: ErrSilent} {
		conn, err := d.TCP(t.Context(), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), port))
		if !errors.Is(err, want) {
			t.Errorf("TCP to port %d: %v, want %v", port, err, want)
		}
		if err == nil {
			_ = conn.Close()
		}
	}
	for port, want := range map[uint16]error{79: ErrClosed, 81: ErrSilent} {
		conn, err := d.UDP(t.Context(), netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), port))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte("hi"))
		if _, err := conn.Read(make([]byte, 10)); !errors.Is(err, want) {
			t.Errorf("UDP to port %d: %v, want %v", port, err, want)
		}
		_ = conn.Close()
	}
}

// A device tries to use the worker's HTTP client to get at something else.
func TestNetnsRedirects(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24", "192.0.2.11/24", "192.0.2.200/24")
	near := netnstest.Current(t)
	near.AddAddr(t, "lo", "169.254.169.254/32")
	secret := func(c net.Conn) { _, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecret") }
	forbidden := map[string]*atomic.Int32{}
	for _, address := range []string{"127.0.0.1:80", "169.254.169.254:80", "192.0.2.1:80"} {
		forbidden[address] = serve(t, near, address, secret)
	}
	for _, address := range []string{"192.0.2.11:80", "192.0.2.200:80"} {
		forbidden[address] = serve(t, far, address, secret)
	}
	var location atomic.Value
	serve(t, far, "192.0.2.10:80", func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "HTTP/1.1 302 Found\r\nConnection: close\r\nContent-Length: 0\r\nLocation: "+location.Load().(string)+"\r\n\r\n")
	})
	fine := serve(t, far, "192.0.2.10:8080", func(c net.Conn) {
		_, _ = c.Read(make([]byte, 4096))
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
	})
	// The name's address changes with every lookup.
	var lookups atomic.Int32
	d := dialer(t, Config{Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
		switch {
		case name == "device.example":
			return []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.10")}, nil
		case name == "rebind.example" && lookups.Add(1)%2 == 1:
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}}, job("192.0.2.10", "192.0.2.200", "192.0.2.128/25"))
	client := &http.Client{Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	get := func(target string) (string, error) {
		location.Store(target)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://192.0.2.10/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	for _, target := range []string{
		"http://127.0.0.1/", "http://localhost/", "http://[::1]/", "http://[::ffff:127.0.0.1]/", "http://0.0.0.0/", "http://0/", "http://127.1/",
		"http://169.254.169.254/latest/meta-data/", "http://192.0.2.1/", "http://192.0.2.11/", "http://192.0.2.200/", "http://user@127.0.0.1/",
		"file:///etc/passwd", "gopher://127.0.0.1/",
	} {
		if body, err := get(target); err == nil {
			t.Errorf("%s: %q", target, body)
		}
	}
	// It goes around in circles, first at the right address and then at loopback.
	if body, err := get("http://rebind.example/"); err == nil {
		t.Errorf("a name that changes its address: %q", body)
	}
	if body, err := get("http://192.0.2.10/"); err == nil || !strings.Contains(err.Error(), "redirects") {
		t.Errorf("a loop: %q, %v", body, err)
	}
	for _, target := range []string{"http://192.0.2.10:8080/", "http://device.example:8080/"} {
		if body, err := get(target); err != nil || body != "ok" {
			t.Errorf("%s: %q, %v", target, body, err)
		}
	}
	if fine.Load() != 2 {
		t.Errorf("the device's other port was reached %d times, want 2", fine.Load())
	}
	for address, n := range forbidden {
		if n.Load() != 0 {
			t.Errorf("%s was reached %d times", address, n.Load())
		}
	}
}

func TestNetnsConnectionsEnd(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24")
	serve(t, far, "192.0.2.10:80", func(c net.Conn) { // it never stops talking
		b := make([]byte, 64<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	})
	serve(t, far, "192.0.2.10:81", func(c net.Conn) { // it says a little, for ever
		for {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	heard := make(chan int, 1)
	serve(t, far, "192.0.2.10:9100", func(c net.Conn) {
		b, _ := io.ReadAll(c)
		heard <- len(b)
	})
	d := dialer(t, Config{Lifetime: time.Second, MaxRead: 100_000}, job("192.0.2.10"))
	open := func(address string) net.Conn {
		c, err := d.TCP(t.Context(), to(address))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open("192.0.2.10:80")
	if b, err := io.ReadAll(c); len(b) != 100_000 || !errors.Is(err, ErrTooMuch) {
		t.Errorf("read %d bytes, then %v", len(b), err)
	}
	_ = c.Close()
	c, err := d.WithMaxRead(300_000).TCP(t.Context(), to("192.0.2.10:80"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); len(b) != 300_000 || !errors.Is(err, ErrTooMuch) {
		t.Errorf("with a higher limit, read %d bytes, then %v", len(b), err)
	}
	_ = c.Close()

	c = open("192.0.2.10:81")
	start := time.Now()
	for b := make([]byte, 1); ; {
		_ = c.SetReadDeadline(time.Now().Add(time.Hour)) // which it doesn't get
		if _, err := c.Read(b); err != nil {
			break
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it went on for %v", took)
	}
	_ = c.SetDeadline(time.Time{})
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Error("it went on after the end")
	}
	_ = c.Close()

	c = open("192.0.2.10:9100")
	if n, err := c.Write([]byte("GET / HTTP/1.1\r\n\r\n")); n != 0 || !errors.Is(err, ErrReadOnly) {
		t.Errorf("wrote %d bytes to a printer, %v", n, err)
	}
	_ = c.Close()
	if n := <-heard; n != 0 {
		t.Errorf("the printer got %d bytes", n)
	}
	if err := c.Close(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("closing it twice: %v", err)
	}
}

// A device gets excluded while the worker is connected to it, and then nothing is known for a
// while.
func TestNetnsExcludedInTheMiddle(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24", "192.0.2.11/24")
	untilClosed := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	fragile := serve(t, far, "192.0.2.10:80", untilClosed)
	serve(t, far, "192.0.2.11:80", untilClosed)
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits, Lifetime: time.Minute}, job("192.0.2.10", "192.0.2.11"))
	dialed := func(address string) net.Conn {
		t.Helper()
		c, err := d.TCP(t.Context(), to(address))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	reading := func(c net.Conn) chan error {
		ended := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); ended <- err }()
		return ended
	}
	excluded, other := dialed("192.0.2.10:80"), dialed("192.0.2.11:80")
	excludedEnds, otherEnds := reading(excluded), reading(other)
	for fragile.Load() == 0 { // it counts a moment after we're connected
		time.Sleep(time.Millisecond)
	}
	before := fragile.Load()

	limits.Set(Moment()+25*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	select {
	case err := <-excludedEnds:
		if err == nil {
			t.Error("the connection to the excluded device said something")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the connection to the excluded device is still open")
	}
	if _, err := excluded.Write([]byte("x")); err == nil {
		t.Error("it can still be written to")
	}
	_ = excluded.Close()
	if _, err := d.TCP(t.Context(), to("192.0.2.10:80")); why(err) != Excluded {
		t.Errorf("connecting to the excluded device: %v", err)
	}
	if c, err := d.UDP(t.Context(), to("192.0.2.10:53")); why(err) != Excluded {
		t.Errorf("sending to the excluded device: %v, %v", c, err)
	}
	if _, err := other.Write([]byte("x")); err != nil {
		t.Errorf("the other device's connection is gone too: %v", err)
	}

	// Nothing is known any more. Whoever wants to connect waits until something is.
	limits.mu.Lock()
	limits.clock = func() time.Duration { return limits.asOf + MaxAge }
	limits.mu.Unlock()
	if _, err := other.Write([]byte("x")); !errors.Is(err, ErrOutdated) {
		t.Errorf("writing without knowing what's excluded: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := d.TCP(ctx, to("192.0.2.11:80")); !errors.Is(err, ErrOutdated) || errors.Is(err, ErrSilent) {
		t.Errorf("connecting without knowing what's excluded: %v", err)
	}
	connected := make(chan error, 1)
	go func() {
		c, err := d.TCP(t.Context(), to("192.0.2.11:80"))
		if err == nil {
			_ = c.Close()
		}
		connected <- err
	}()
	select {
	case err := <-connected:
		t.Fatalf("it didn't wait: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	limits.mu.Lock()
	limits.clock = nil
	limits.mu.Unlock()
	limits.Set(Moment()+26*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	if err := <-connected; err != nil {
		t.Errorf("once it's known again: %v", err)
	}
	_ = other.Close()
	if err := <-otherEnds; err == nil {
		t.Error("the other device said something")
	}
	if n := fragile.Load(); n != before {
		t.Errorf("the excluded device got %d more connections", n-before)
	}
}

// A connection can wait for its turn for a long time, and a device that's excluded meanwhile doesn't get it
// any more.
func TestNetnsExcludedWhileItWaits(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24", "192.0.2.11/24")
	fragile := serve(t, far, "192.0.2.10:80", nil)
	serve(t, far, "192.0.2.11:80", nil)
	j := job("192.0.2.10", "192.0.2.11")
	j.Profile.Rate = 1 // so the second one has to wait for a second
	limits := nothingExcluded()
	d := dialer(t, Config{Limits: limits}, j)
	first, err := d.TCP(t.Context(), to("192.0.2.11:80"))
	if err != nil {
		t.Fatal(err)
	}
	_ = first.Close()
	time.AfterFunc(300*time.Millisecond, func() {
		limits.Set(Moment()+48*time.Hour, map[string][]netip.Prefix{"lan": {netip.MustParsePrefix("192.0.2.10/32")}})
	})
	if c, err := d.TCP(t.Context(), to("192.0.2.10:80")); why(err) != Excluded {
		t.Errorf("got %v, with the error %v", c, err)
	}
	time.Sleep(50 * time.Millisecond) // it counts a moment later
	if n := fragile.Load(); n != 0 {
		t.Errorf("the excluded device got %d connections", n)
	}
}

func TestNetnsLimits(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	far := lan(t, "192.0.2.10/24", "192.0.2.11/24")
	untilClosed := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	serve(t, far, "192.0.2.10:80", untilClosed)
	serve(t, far, "192.0.2.11:80", untilClosed)
	var now, most atomic.Int32 // how many connections the worker has
	run := func(d *Dialer, n int, addresses ...string) time.Duration {
		most.Store(0)
		start := time.Now()
		var wg sync.WaitGroup
		for i := range n {
			wg.Go(func() {
				c, err := d.TCP(t.Context(), to(addresses[i%len(addresses)]))
				if err != nil {
					t.Error(err)
					return
				}
				n := now.Add(1)
				for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
				}
				time.Sleep(20 * time.Millisecond)
				now.Add(-1)
				_ = c.Close()
			})
		}
		wg.Wait()
		return time.Since(start)
	}
	slow := job("192.0.2.10", "192.0.2.11")
	slow.Profile.Rate, slow.Profile.ConnectTimeout = 50, durationpb.New(5*time.Second)
	// 5 at once, and then 50 a second: 45 more take 0.9 s. Both targets are one device, so it's the
	// same for the two together.
	for _, addresses := range [][]string{{"192.0.2.10:80"}, {"192.0.2.10:80", "192.0.2.11:80"}} {
		if took := run(dialer(t, Config{}, slow), 50, addresses...); took < 850*time.Millisecond {
			t.Errorf("50 connections to %v took %v", addresses, took)
		}
	}
	narrow := job("192.0.2.10", "192.0.2.11")
	narrow.Profile.Concurrency, narrow.Profile.ConnectTimeout = 3, durationpb.New(5*time.Second)
	for _, addresses := range [][]string{{"192.0.2.10:80"}, {"192.0.2.10:80", "192.0.2.11:80"}} {
		run(dialer(t, Config{}, narrow), 40, addresses...)
		if n := most.Load(); n != 3 {
			t.Errorf("%d connections to %v at once, want 3", n, addresses)
		}
	}
	// The worker's own limits hold as well.
	if took := run(dialer(t, Config{Rate: 50}, job("192.0.2.10", "192.0.2.11")), 50, "192.0.2.10:80", "192.0.2.11:80"); took < 850*time.Millisecond {
		t.Errorf("50 connections of one worker took %v", took)
	}
	run(dialer(t, Config{Concurrency: 3}, job("192.0.2.10", "192.0.2.11")), 40, "192.0.2.10:80", "192.0.2.11:80")
	if n := most.Load(); n != 3 {
		t.Errorf("%d connections of one worker at once, want 3", n)
	}

	// Whoever gives up waiting leaves nothing behind.
	one := job("192.0.2.10")
	one.Profile.Concurrency = 1
	d := dialer(t, Config{Concurrency: 1}, one)
	first, err := d.TCP(t.Context(), to("192.0.2.10:80"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := d.TCP(ctx, to("192.0.2.10:80")); !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrSilent) {
		t.Errorf("without a free slot: %v", err)
	}
	_ = first.Close()
	again, err := d.TCP(t.Context(), to("192.0.2.10:80"))
	if err != nil {
		t.Fatal(err)
	}
	_ = again.Close()
}

// Whatever goes through a router shares one limit, over all jobs. A host on the worker's own network doesn't, and neither
// does one that only looks as if it were elsewhere, once it has taken a connection.
func TestNetnsThroughARouter(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	near := netnstest.Current(t)
	// Nothing can be forwarded in here. So the hosts behind the router are on the router itself, and what has no hop left by
	// then is dropped, as a real one does. For one of them, a firewall refuses in its name before that, as some do.
	router := lan(t, "192.0.2.254/24", "192.0.2.10/24", "192.0.2.11/24", "192.0.2.12/24", "198.51.100.10/32", "198.51.100.11/32")
	router.Run(t, "nft", `add table ip way; add chain ip way in { type filter hook prerouting priority 0; }; add chain ip way local { type filter hook input priority 0; };
		add rule ip way in ip daddr 198.51.100.10 ip ttl < 2 drop;
		add rule ip way local ip daddr 198.51.100.11 ip ttl < 2 reject with tcp reset`)
	near.Run(t, "ip", "route", "add", "198.51.100.0/24", "via", "192.0.2.254")
	hold := func(c net.Conn) { _, _ = io.Copy(io.Discard, c) }
	for _, address := range []string{"192.0.2.10:22", "192.0.2.11:777", "198.51.100.10:22", "198.51.100.11:777"} {
		serve(t, router, address, hold)
	}

	// 20 connections, to ports that are closed. With 10 a second, that's almost 2 seconds.
	took := func(cfg Config, one bool, before func(*Dialer), addresses ...string) time.Duration {
		t.Helper()
		var dialers []*Dialer
		for _, a := range addresses { // each is a job of its own, with the same worker
			j := job(a)
			j.Profile.TcpPorts, j.Profile.ConnectTimeout = []*enrichv1.PortRange{{First: 1, Last: 1000}}, durationpb.New(5*time.Second)
			if one {
				j.Profile.Concurrency = 1
			}
			if len(dialers) == 0 {
				dialers = append(dialers, dialer(t, cfg, j))
				dialers[0].gate.SetRouted(map[string]int{j.GetAddressSpaceId(): 600})
				continue
			}
			d, err := dialers[0].gate.For(t.Context(), j)
			if err != nil {
				t.Fatal(err)
			}
			dialers = append(dialers, d)
		}
		if before != nil {
			before(dialers[0])
		}
		for i, a := range addresses {
			if err := dialers[i].Route(t.Context(), netip.MustParseAddr(a)); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				n := i % len(addresses)
				if _, err := dialers[n].TCP(t.Context(), netip.AddrPortFrom(netip.MustParseAddr(addresses[n]), uint16(500+i))); !errors.Is(err, ErrClosed) {
					t.Errorf("%s: %v", addresses[n], err)
				}
			})
		}
		wg.Wait()
		return time.Since(start)
	}
	opens := func(address string) func(*Dialer) {
		return func(d *Dialer) {
			t.Helper()
			conn, err := d.TCP(t.Context(), to(address))
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
		}
	}
	slow, elsewhere := 1800*time.Millisecond, func() []netip.Prefix { return nil }
	for what, c := range map[string]struct {
		cfg       Config
		before    func(*Dialer)
		addresses []string
		far       bool
		one       bool // connection at a time
	}{
		"behind a router":                                   {addresses: []string{"198.51.100.10"}, far: true},
		"two jobs behind a router, together":                {addresses: []string{"198.51.100.10", "198.51.100.11"}, far: true},
		"on the worker's own network":                       {addresses: []string{"192.0.2.12"}},
		"next to it, and it doesn't look like that":         {cfg: Config{Nets: elsewhere}, addresses: []string{"192.0.2.10"}},
		"the same, by a port that turned out to be open":    {cfg: Config{Nets: elsewhere}, before: opens("192.0.2.11:777"), addresses: []string{"192.0.2.11"}},
		"the same, for a job with one connection at a time": {cfg: Config{Nets: elsewhere}, one: true, before: opens("192.0.2.11:777"), addresses: []string{"192.0.2.11"}},
		"next to it, and it only refuses":                   {cfg: Config{Nets: elsewhere}, addresses: []string{"192.0.2.12"}, far: true},
		"behind a router, and nothing looks near":           {cfg: Config{Nets: elsewhere}, addresses: []string{"198.51.100.10"}, far: true},
		"behind a firewall that refuses in its name":        {cfg: Config{Nets: elsewhere}, addresses: []string{"198.51.100.11"}, far: true},
		"the same, and a port is open":                      {cfg: Config{Nets: elsewhere}, before: opens("198.51.100.11:777"), addresses: []string{"198.51.100.11"}, far: true},
		// One hop more, as from a container, and the router itself is the last one that a packet gets to.
		"two hops away, for a worker in a container": {cfg: Config{Nets: elsewhere, NearHops: 2}, addresses: []string{"198.51.100.10"}},
		// Other jobs keep the routers' limit busy for longer than a knock has time.
		"next to it, while a lot goes through routers": {cfg: Config{Nets: elsewhere}, addresses: []string{"192.0.2.10"}, before: func(d *Dialer) {
			for range 50 {
				d.gate.routers.limit(d.rules.space).Reserve()
			}
		}},
	} {
		if d := took(c.cfg, c.one, c.before, c.addresses...); d >= slow != c.far {
			t.Errorf("%s: it took %v", what, d)
		}
	}
}

// The host can stop allowing an address just after admission. The socket must be
// refused before it reaches the closed port on the other end.
func TestNetnsGuardClosesAfterAdmission(t *testing.T) {
	if !netnstest.Enter(t) {
		return
	}
	lan(t, "192.0.2.10/24")
	var checks atomic.Int32
	d := dialer(t, Config{Lets: func(netip.Addr) bool { return checks.Add(1) <= 2 }}, job("192.0.2.10"))
	if c, err := d.TCP(t.Context(), to("192.0.2.10:80")); why(err) != Guarded {
		t.Errorf("got %v, %v, want refusal by the guard", c, err)
	}
	left(t, d, 0)
}
