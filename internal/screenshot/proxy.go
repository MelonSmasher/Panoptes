package screenshot

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// Dialer connects on behalf of a page. dial.Dialer is one: it only lets a job connect to the job's
// own targets.
type Dialer interface {
	TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error)
}

// Reach is what a page can connect to: one device, and nothing on it but the ports that are known
// to have web pages. A page can send what it likes to wherever it can connect, and other services
// might do as it says.
type Reach struct {
	IP    netip.Addr
	Ports []uint16
	// TLS are those of the ports that speak it. On all others, the proxy sees to it that a page only reads.
	TLS []uint16
	// Names are the ones that stand for the device, in lower case. No name is ever looked up: a page
	// could make up names to tell somebody something, or have one mean another address later.
	Names []string
}

// address returns where a host and a port lead, if that's within reach.
func (r Reach) address(host string, port uint16) (netip.AddrPort, bool) {
	ip, err := netip.ParseAddr(host)
	if err != nil && slices.Contains(r.Names, strings.ToLower(strings.TrimSuffix(host, "."))) {
		ip, err = r.IP, nil
	}
	return netip.AddrPortFrom(r.IP, port), err == nil && ip == r.IP && slices.Contains(r.Ports, port)
}

const (
	// A page can open this many connections at a time and in all, and receive and send this much.
	// The first is what a browser opens to one server by itself.
	maxOpen        = 6
	maxConnections = 400
	maxReceived    = 32 << 20
	maxSent        = 512 << 10
	// greetTime is how long the browser has to say where it wants to go.
	greetTime = 5 * time.Second
	// dialTime is how long connecting may take, with the wait for a turn.
	dialTime = 10 * time.Second
)

// proxy is a SOCKS5 server for one picture (RFC 1928). It takes no logins, and only connects over
// TCP. Names come to it as they are, so the browser never looks one up.
type proxy struct {
	dialer         Dialer
	reach          Reach
	slots          chan struct{}
	count          atomic.Int64
	received, sent atomic.Int64 // how much is left
}

func newProxy(d Dialer, reach Reach) *proxy {
	reach.IP = reach.IP.Unmap()
	p := &proxy{dialer: d, reach: reach, slots: make(chan struct{}, maxOpen)}
	p.received.Store(maxReceived)
	p.sent.Store(maxSent)
	return p
}

// serve works until ctx is cancelled. Then it closes every connection, and returns once they're
// gone.
func (p *proxy) serve(ctx context.Context, ln net.Listener) {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		if err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(50 * time.Millisecond):
			}
			continue
		}
		if p.count.Add(1) > maxConnections {
			_ = conn.Close()
			continue
		}
		wg.Go(func() {
			defer func() { _ = conn.Close() }()
			defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
			select {
			case p.slots <- struct{}{}:
				defer func() { <-p.slots }()
				p.handle(ctx, conn)
			case <-ctx.Done():
			}
		})
	}
}

// SOCKS5's answers.
const (
	socksDone       = 0
	socksNotAllowed = 2
	socksNoHost     = 4
	socksRefused    = 5
	socksNoCommand  = 7
	socksNoAddress  = 8
)

var errSocks = errors.New("that isn't SOCKS5")

func (p *proxy) handle(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(greetTime))
	host, port, code, err := greet(conn)
	if err != nil {
		return
	}
	answer := func(code byte) error {
		_, err := conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return err
	}
	if code != socksDone {
		_ = answer(code)
		return
	}
	to, ok := p.reach.address(host, port)
	if !ok {
		_ = answer(socksNotAllowed)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	dialing, cancel := context.WithTimeout(ctx, dialTime)
	out, err := p.dialer.TCP(dialing, to)
	cancel()
	if err != nil {
		var refused *dial.RefusedError
		code := byte(socksNoHost)
		switch {
		case errors.As(err, &refused):
			code = socksNotAllowed
		case errors.Is(err, dial.ErrClosed):
			code = socksRefused
		}
		_ = conn.SetDeadline(time.Now().Add(greetTime))
		_ = answer(code)
		return
	}
	defer func() { _ = out.Close() }()
	defer context.AfterFunc(ctx, func() { _ = out.Close() })()
	if answer(socksDone) != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = onlyReading(out, &counted{conn, &p.sent}, slices.Contains(p.reach.TLS, port))
		// A browser that hangs up isn't waiting for an answer.
		_ = out.Close()
	})
	_, _ = io.Copy(conn, &counted{out, &p.received})
	_ = conn.Close()
	_ = out.Close()
	wg.Wait()
}

// greet reads what the browser wants, up to its answer. The error means that there's no point in
// answering.
func greet(conn io.ReadWriter) (host string, port uint16, code byte, err error) {
	var b [256]byte
	read := func(n int) error { _, err := io.ReadFull(conn, b[:n]); return err }
	if err := read(2); err != nil || b[0] != 5 {
		return "", 0, 0, errors.Join(errSocks, err)
	}
	if err := read(int(b[1])); err != nil {
		return "", 0, 0, err
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil { // no login
		return "", 0, 0, err
	}
	if err := read(4); err != nil || b[0] != 5 || b[2] != 0 {
		return "", 0, 0, errors.Join(errSocks, err)
	}
	command, kind := b[1], b[3]
	switch kind {
	case 1, 4:
		n := map[byte]int{1: 4, 4: 16}[kind]
		if err := read(n); err != nil {
			return "", 0, 0, err
		}
		ip, _ := netip.AddrFromSlice(b[:n])
		host = ip.Unmap().String()
	case 3:
		if err := read(1); err != nil {
			return "", 0, 0, err
		}
		n := int(b[0])
		if err := read(n); err != nil {
			return "", 0, 0, err
		}
		host = string(b[:n])
	default:
		return "", 0, socksNoAddress, nil
	}
	if err := read(2); err != nil {
		return "", 0, 0, err
	}
	port = binary.BigEndian.Uint16(b[:2])
	if command != 1 { // CONNECT
		return "", 0, socksNoCommand, nil
	}
	return host, port, socksDone, nil
}

// counted takes what's read from the number of bytes that a page has left. All connections of a page
// share that. Each takes what it might read before it does, and gives back what it didn't.
type counted struct {
	r    io.Reader
	left *atomic.Int64
}

func (c *counted) Read(b []byte) (int, error) {
	var most int64
	for {
		left := c.left.Load()
		if left <= 0 {
			return 0, io.EOF
		}
		most = min(left, int64(len(b)))
		if c.left.CompareAndSwap(left, left-most) {
			break
		}
	}
	n, err := c.r.Read(b[:most])
	c.left.Add(most - int64(n))
	return n, err
}
