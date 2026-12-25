package screenshot

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

type dialFunc func(ctx context.Context, to netip.AddrPort) (net.Conn, error)

func (f dialFunc) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) { return f(ctx, to) }

var reach = Reach{IP: netip.MustParseAddr("192.0.2.7"), Ports: []uint16{80, 8443}, TLS: []uint16{8443}, Names: []string{"nas.example.com"}}

// startProxy returns the way to a proxy, and what stops it.
func startProxy(t *testing.T, d Dialer) (connect func() net.Conn, stop func()) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "p")
	ln, err := listen(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); newProxy(d, reach).serve(ctx, ln) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return func() net.Conn {
		var nd net.Dialer
		c, err := nd.DialContext(t.Context(), "unix", path)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(20 * time.Second))
		t.Cleanup(func() { _ = c.Close() })
		return c
	}, stop
}

func name(s string, port ...byte) []byte {
	return append(append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(s))}, s...), port...)
}

func TestWhereThePageCanGo(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	var asked []string
	connect, _ := startProxy(t, dialFunc(func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, to.String())
		if to.Port() == 8443 {
			return nil, &dial.RefusedError{Addr: to.Addr(), Why: dial.Excluded}
		}
		return nil, dial.ErrClosed
	}))
	v4 := func(a, b, c, d byte, port ...byte) []byte {
		return append([]byte{5, 1, 0, 5, 1, 0, 1, a, b, c, d}, port...)
	}
	mapped := append(append([]byte{5, 1, 0, 5, 1, 0, 4}, netip.MustParseAddr("::ffff:192.0.2.7").AsSlice()...), 0, 80)
	for what, tt := range map[string]struct {
		says []byte
		code byte
		asks string
	}{
		"the device":             {v4(192, 0, 2, 7, 0, 80), socksRefused, "192.0.2.7:80"},
		"an excluded one":        {v4(192, 0, 2, 7, 0x20, 0xfb), socksNotAllowed, "192.0.2.7:8443"},
		"its name":               {name("NAS.example.com.", 0, 80), socksRefused, "192.0.2.7:80"},
		"in IPv6 clothes":        {mapped, socksRefused, "192.0.2.7:80"},
		"another port":           {v4(192, 0, 2, 7, 0, 22), socksNotAllowed, ""},
		"port 0":                 {v4(192, 0, 2, 7, 0, 0), socksNotAllowed, ""},
		"another device":         {v4(192, 0, 2, 8, 0, 80), socksNotAllowed, ""},
		"loopback":               {v4(127, 0, 0, 1, 0, 80), socksNotAllowed, ""},
		"metadata":               {v4(169, 254, 169, 254, 0, 80), socksNotAllowed, ""},
		"another name":           {name("secret.evil.example", 0, 80), socksNotAllowed, ""},
		"no name":                {name("", 0, 80), socksNotAllowed, ""},
		"an odd way to write it": {name("3221225991", 0, 80), socksNotAllowed, ""},
		"listening":              {append([]byte{5, 1, 0, 5, 2, 0, 1}, 192, 0, 2, 7, 0, 80), socksNoCommand, ""},
		"UDP":                    {append([]byte{5, 1, 0, 5, 3, 0, 1}, 192, 0, 2, 7, 0, 80), socksNoCommand, ""},
		"no kind of address":     {[]byte{5, 1, 0, 5, 1, 0, 9}, socksNoAddress, ""},
	} {
		mu.Lock()
		asked = nil
		mu.Unlock()
		c := connect()
		if _, err := c.Write(tt.says); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 12)
		if _, err := io.ReadFull(c, b); err != nil || !bytes.Equal(b[:4], []byte{5, 0, 5, tt.code}) {
			t.Errorf("%s: %v, %v; want the code %d", what, b, err, tt.code)
		}
		mu.Lock()
		if got := append(asked, "")[0]; got != tt.asks {
			t.Errorf("%s: it connects to %q, want %q", what, got, tt.asks)
		}
		mu.Unlock()
	}
	for what, says := range map[string]string{"HTTP": "GET / HTTP/1.1\r\n\r\n", "SOCKS4": "\x04\x01\x00\x50\xc0\x00\x02\x07\x00", "nonsense": "\x05\x01\x00\x07\x07\x07\x07"} {
		c := connect()
		_, _ = c.Write([]byte(says))
		if b, _ := io.ReadAll(c); len(b) > 2 {
			t.Errorf("%s gets the answer %v", what, b)
		}
	}
}

// A page can't take or send more than its share, and nothing of it is left when its time is up.
func TestHowMuchAPageGets(t *testing.T) {
	t.Parallel()
	var got int64
	device := func(send bool, done chan struct{}) dialFunc {
		return func(context.Context, netip.AddrPort) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer close(done)
				if send {
					_, _ = io.Copy(b, endless{})
				} else {
					got, _ = io.Copy(io.Discard, b)
				}
			}()
			return a, nil
		}
	}
	open := func(c net.Conn) {
		_, _ = c.Write(name("nas.example.com", 0x20, 0xfb))
		if _, err := io.ReadFull(c, make([]byte, 12)); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	connect, _ := startProxy(t, device(true, done))
	c := connect()
	open(c)
	if n, err := io.Copy(io.Discard, c); n != maxReceived {
		t.Errorf("a page receives %d bytes, %v, want %d", n, err, maxReceived)
	}
	<-done

	done = make(chan struct{})
	connect, _ = startProxy(t, device(false, done))
	c = connect()
	open(c)
	_, _ = c.Write([]byte{0x16, 3, 1, 0, 200, 1}) // or else it has to be HTTP
	_, _ = io.Copy(c, endless{})
	<-done
	if got != maxSent {
		t.Errorf("a page sends %d bytes, want %d", got, maxSent)
	}

	held := make(chan struct{})
	connect, stop := startProxy(t, device(false, held))
	c = connect()
	open(c)
	stop()
	<-held
	if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("after the end, the connection is still there: %v", err)
	}
}

type endless struct{}

func (endless) Read(b []byte) (int, error) { return len(b), nil }

// slow is a reader that takes its time, so that others read meanwhile.
type slow struct{}

func (slow) Read(b []byte) (int, error) {
	time.Sleep(time.Millisecond)
	return len(b), nil
}

// However many connections a page has, together they get no more than one would.
func TestConnectionsShareTheirAllowance(t *testing.T) {
	t.Parallel()
	const all = 100_000
	var left, got atomic.Int64
	left.Store(all)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			n, _ := io.CopyBuffer(struct{ io.Writer }{io.Discard}, &counted{slow{}, &left}, make([]byte, 3000))
			got.Add(n)
		})
	}
	wg.Wait()
	if got.Load() != all || left.Load() != 0 {
		t.Errorf("together they got %d bytes, and %d are left; want %d", got.Load(), left.Load(), all)
	}
	// What a connection doesn't use, the others get.
	left.Store(10)
	c := &counted{strings.NewReader("abc"), &left}
	if n, err := c.Read(make([]byte, 100)); n != 3 || err != nil || left.Load() != 7 {
		t.Errorf("after %d bytes, %v, there are %d left", n, err, left.Load())
	}
}
