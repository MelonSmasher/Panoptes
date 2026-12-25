package outbound

import (
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// names is a DNS for tests. A name's answers come in turn, and the last one stays.
type names map[string]*answers

type answers struct {
	lists [][]netip.Addr
	err   error
	asked atomic.Int32
}

func to(lists ...string) *answers {
	a := &answers{}
	for _, l := range lists {
		var addrs []netip.Addr
		for s := range strings.SplitSeq(l, " ") {
			addrs = append(addrs, netip.MustParseAddr(s))
		}
		a.lists = append(a.lists, addrs)
	}
	return a
}

func (n names) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a := n[host]
	if a == nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	i := int(a.asked.Add(1)) - 1
	if a.err != nil {
		return nil, a.err
	}
	return a.lists[min(i, len(a.lists)-1)], nil
}

func guard(t *testing.T, cfg Config) *Guard {
	t.Helper()
	if cfg.Resolver == nil {
		cfg.Resolver = names{}
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = func() ([]net.Addr, error) {
			return []net.Addr{&net.IPNet{IP: net.IPv4(198, 51, 100, 5), Mask: net.CIDRMask(24, 32)}}, nil
		}
	}
	g, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func allow(t *testing.T, list ...string) []Destination {
	t.Helper()
	var all []Destination
	for _, s := range list {
		d, err := ParseDestination(s)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, d)
	}
	return all
}

func TestCheck(t *testing.T) {
	t.Parallel()
	g := guard(t, Config{
		Own:      []string{"postgres", "nats.internal", "192.0.2.10", "stopped"},
		Resolver: names{"postgres": to("172.18.0.2 fd00:18::2"), "nats.internal": to("172.18.0.3")},
	})
	for addr, blocked := range map[string]bool{
		"192.0.2.7":       false,
		"203.0.113.9":     false,
		"10.0.0.5":        false, // private networks are fine
		"192.168.1.5":     false,
		"172.18.0.4":      false,
		"fd00:18::4":      false,
		"2001:db8::7":     false,
		"100.64.0.1":      false,
		"198.51.100.6":    false,
		"198.51.100.5":    true, // this host
		"172.18.0.2":      true, // the database
		"fd00:18::2":      true,
		"172.18.0.3":      true, // the message bus
		"192.0.2.10":      true, // a service given by its address
		"127.0.0.1":       true,
		"127.8.9.10":      true,
		"0.0.0.0":         true,
		"0.1.2.3":         true,
		"::":              true,
		"::1":             true,
		"169.254.1.1":     true,
		"fe80::1":         true,
		"fe80::1%eth0":    true,
		"febf::1":         true,
		"fec0::1":         true,
		"224.0.0.251":     true,
		"255.255.255.255": true,
		"240.0.0.1":       true,
		"ff02::1":         true,
		// Metadata services.
		"169.254.169.254": true,
		"100.100.100.200": true,
		"168.63.129.16":   true,
		"192.0.0.192":     true,
		"fd00:ec2::254":   true,
		"fd20:ce::254":    true,
		// IPv4 addresses, dressed up.
		"::ffff:127.0.0.1":   true,
		"::ffff:172.18.0.2":  true,
		"::ffff:192.0.2.7":   false,
		"::127.0.0.1":        true,
		"::ffff:0:7f00:1":    true,
		"::ffff:0:ac12:2":    true,
		"64:ff9b::7f00:1":    true,
		"64:ff9b::a9fe:a9fe": true,
		"64:ff9b::192.0.2.7": false,
		"64:ff9b:1::7f00:1":  true,
		"2002:7f00:1::":      true,
		"2001:0:7f00:1::":    true,
	} {
		err := g.check(t.Context(), netip.MustParseAddr(addr), 443)
		var b *BlockedError
		if errors.As(err, &b) != blocked || (err != nil) != blocked {
			t.Errorf("check(%s) = %v, want blocked: %v", addr, err, blocked)
		}
	}
}

func TestAllow(t *testing.T) {
	t.Parallel()
	g := guard(t, Config{Own: []string{"192.0.2.10"}, Allow: allow(t, "192.0.2.10:443", "127.0.0.0/30", "[::1]:25", "198.51.100.5")})
	for to, fine := range map[string]bool{
		"192.0.2.10:443":          true,
		"192.0.2.10:4222":         false,
		"[::ffff:192.0.2.10]:443": true,
		"127.0.0.2:1":             true,
		"127.0.0.4:1":             false,
		"[::1]:25":                true,
		"[::1]:26":                false,
		"198.51.100.5:8080":       true,
	} {
		ap := netip.MustParseAddrPort(to)
		if err := g.check(t.Context(), ap.Addr(), ap.Port()); (err == nil) != fine {
			t.Errorf("check(%s) = %v, want it allowed: %v", to, err, fine)
		}
	}
}

func TestParseDestination(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"", "example.com", "example.com:443", "192.0.2.1:0", "192.0.2.1:99999", "192.0.2.0/33", "fe80::1%eth0", "https://192.0.2.1", "*"} {
		if d, err := ParseDestination(bad); err == nil {
			t.Errorf("ParseDestination(%q) = %v, want an error", bad, d)
		}
	}
}

func TestOwnServicesAreLookedUpAgain(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	dns := names{"postgres": to("172.18.0.2", "172.18.0.9")}
	g := guard(t, Config{Own: []string{"postgres"}, Resolver: dns, Now: func() time.Time { return now }})
	blocked := func(a string) bool { return g.check(t.Context(), netip.MustParseAddr(a), 443) != nil }
	if !blocked("172.18.0.2") || blocked("172.18.0.9") {
		t.Error("the database's address isn't the one that's blocked")
	}
	now = now.Add(ownFor)
	if blocked("172.18.0.2") || !blocked("172.18.0.9") {
		t.Error("the database has moved, and its old address is the one that's blocked")
	}

	// Not knowing where a service is isn't the same as its not being there.
	dns["postgres"].err = &net.DNSError{Err: "server misbehaving", Name: "postgres", IsTemporary: true}
	now = now.Add(ownFor)
	err := g.check(t.Context(), netip.MustParseAddr("192.0.2.7"), 443)
	var b *BlockedError
	if err == nil || errors.As(err, &b) || Failed(err).Permanent {
		t.Errorf("with a DNS that fails, check = %v, want a passing error", err)
	}
}

// server is an HTTP server on loopback, and the guard's way there: the name hooks.example.
func server(t *testing.T, h http.HandlerFunc, start func(*httptest.Server)) (*httptest.Server, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = nil
	start(srv)
	t.Cleanup(srv.Close)
	return srv, srv.Listener.Addr().String()
}

func port(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func get(t *testing.T, c *http.Client, url string) (int, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode, resp.Body.Close()
}

func TestConnectsToWhatItChecked(t *testing.T) {
	t.Parallel()
	var hits atomic.Int32
	_, addr := server(t, func(http.ResponseWriter, *http.Request) { hits.Add(1) }, (*httptest.Server).Start)

	// The name is harmless when it's looked up first, and leads to loopback from then on. A
	// guard that let the dialer look it up again would end up there.
	dns := names{"rebind.example": to("192.0.2.1", "127.0.0.1")}
	g := guard(t, Config{Resolver: dns})
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	conn, err := g.DialContext(ctx, "tcp", net.JoinHostPort("rebind.example", port(t, addr)))
	if err == nil {
		_ = conn.Close()
		t.Error("it connected")
	}
	if n := dns["rebind.example"].asked.Load(); n != 1 {
		t.Errorf("the name was looked up %d times, want once", n)
	}

	// Of a name with several addresses, only the good ones count.
	mixed := guard(t, Config{Resolver: names{"mixed.example": to("169.254.169.254 127.0.0.1")}, Allow: allow(t, addr)})
	if _, err := get(t, mixed.Client(5*time.Second, true), "http://mixed.example:"+port(t, addr)); err != nil || hits.Load() != 1 {
		t.Errorf("a name with one good address: %v, and the server was asked %d times", err, hits.Load())
	}
	// With none that's good, it says why.
	_, err = get(t, guard(t, Config{Resolver: names{"bad.example": to("127.0.0.1 ::1")}}).Client(5*time.Second, true), "http://bad.example:"+port(t, addr))
	if f := Failed(err); !f.Permanent || !strings.Contains(f.Reason, "127.0.0.1") || !strings.Contains(f.Reason, AllowSetting) {
		t.Errorf("a name that leads here: %+v, want it blocked, and how to allow it", f)
	}
	if hits.Load() != 1 {
		t.Error("the server was reached all the same")
	}
}

func TestNoRedirects(t *testing.T) {
	t.Parallel()
	var secret atomic.Int32
	_, inner := server(t, func(http.ResponseWriter, *http.Request) { secret.Add(1) }, (*httptest.Server).Start)
	_, addr := server(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+inner+"/", http.StatusFound)
	}, (*httptest.Server).Start)
	// Even to somewhere that would be allowed.
	code, err := get(t, guard(t, Config{Allow: allow(t, addr, inner)}).Client(5*time.Second, true), "http://"+addr)
	if err != nil || code != http.StatusFound || secret.Load() != 0 {
		t.Errorf("status %d, %v, and the redirect was followed %d times; want the redirect itself", code, err, secret.Load())
	}
}

// Through a proxy, the guard would check where the proxy is, and the proxy could connect to anything.
func TestNoProxy(t *testing.T) { //nolint:paralleltest // it changes the environment, which net/http only reads once
	var asked atomic.Int32
	_, addr := server(t, func(http.ResponseWriter, *http.Request) { asked.Add(1) }, (*httptest.Server).Start)
	for _, name := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"} {
		t.Setenv(name, "http://"+addr)
	}
	client := guard(t, Config{Allow: allow(t, addr)}).Client(5*time.Second, true)
	for _, to := range []string{"http://169.254.169.254/", "https://169.254.169.254/"} {
		_, err := get(t, client, to)
		if err == nil {
			t.Errorf("%s answers", to)
		} else if f := Failed(err); !f.Permanent || !strings.Contains(f.Reason, "169.254.169.254 is blocked") {
			t.Errorf("%s: %+v, want it blocked", to, f)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the proxy from the environment was asked %d times", n)
	}
}

func TestHTTPS(t *testing.T) {
	t.Parallel()
	srv, addr := server(t, func(http.ResponseWriter, *http.Request) {}, (*httptest.Server).StartTLS)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	// The certificate is for example.com and 127.0.0.1.
	dns := names{"example.com": to("127.0.0.1"), "other.test": to("127.0.0.1")}
	trusting := guard(t, Config{Resolver: dns, Allow: allow(t, addr), CA: ca}).Client(5*time.Second, false)
	if code, err := get(t, trusting, "https://example.com:"+port(t, addr)); err != nil || code != http.StatusOK {
		t.Errorf("a certificate from the CA: status %d, %v", code, err)
	}
	for what, try := range map[string]struct {
		client *http.Client
		url    string
		says   string
	}{
		"another name":     {trusting, "https://other.test:" + port(t, addr), "another name"},
		"an unknown CA":    {guard(t, Config{Resolver: dns, Allow: allow(t, addr)}).Client(5*time.Second, false), "https://example.com:" + port(t, addr), "authority"},
		"plain HTTP":       {trusting, "http://example.com:" + port(t, addr), "https://"},
		"a name of nobody": {trusting, "https://nobody.test", "no server with that name"},
		"nobody listening": {guard(t, Config{Allow: allow(t, "127.0.0.1")}).Client(5*time.Second, false), "https://127.0.0.1:1", "refused"},
	} {
		_, err := get(t, try.client, try.url)
		if err == nil {
			t.Errorf("%s: no error", what)
			continue
		}
		if f := Failed(err); !strings.Contains(f.Reason, try.says) {
			t.Errorf("%s: %+v, want something about %q", what, f, try.says)
		}
	}
	if _, err := New(Config{CA: "not a certificate"}); err == nil {
		t.Error("a CA without a certificate is accepted")
	}
}

func TestFailed(t *testing.T) {
	t.Parallel()
	if Failed(nil) != nil {
		t.Error("no error is a failure")
	}
	f := Answered(503, false)
	if got := Failed(errors.Join(errors.New("while sending"), f)); got != f {
		t.Errorf("Failed = %+v, want the failure inside", got)
	}
	if got := Failed(errors.New("password hunter2 rejected")); strings.Contains(got.Reason, "hunter2") {
		t.Errorf("the reason quotes the error: %q", got.Reason)
	}
	if got := Failed(context.DeadlineExceeded); !strings.Contains(got.Reason, "in time") || got.Permanent || !got.Down || f.Down {
		t.Errorf("a timeout: %+v", got)
	}
}
