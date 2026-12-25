package enrolltest

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// The names of an installation behind one port. They only exist in tests.
const (
	EnrollName = "enroll.panoptes.example.com"
	BusName    = "bus.panoptes.example.com"
)

// OnePort is what an ingress is: it has a single port, and passes each connection on by the name that its TLS handshake asks for. It
// doesn't end TLS. Whoever waits for the other side to speak first gets nowhere.
type OnePort struct {
	// Idle is after how long it closes a connection on which nobody sends anything. Zero: never. Set it before anybody connects.
	Idle time.Duration

	ln net.Listener

	mu    sync.Mutex
	to    map[string]string // the address behind each name
	conns map[net.Conn]struct{}
	names map[string]int // how many connections there were for each
	down  bool
}

// NewOnePort listens until the test ends.
func NewOnePort(t testing.TB) *OnePort {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &OnePort{ln: ln, to: map[string]string{}, conns: map[net.Conn]struct{}{}, names: map[string]int{}}
	t.Cleanup(func() {
		_ = ln.Close()
		p.Set(false)
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.pass(c)
		}
	}()
	return p
}

// Port is the only one there is.
func (p *OnePort) Port() string {
	_, port, _ := net.SplitHostPort(p.ln.Addr().String())
	return port
}

// Route passes connections for a name on to an address.
func (p *OnePort) Route(name, address string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.to[name] = address
}

// Set takes it down, as when an ingress restarts, or brings it back. Whoever is connected loses that.
func (p *OnePort) Set(up bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down = !up
	if !up {
		for c := range p.conns {
			_ = c.Close()
		}
		clear(p.conns)
	}
}

// Connections returns how many there have been for a name.
func (p *OnePort) Connections(name string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.names[name]
}

func (p *OnePort) pass(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	name, hello := nameIn(c)
	_ = c.SetReadDeadline(time.Time{})
	p.mu.Lock()
	to := p.to[name]
	if to == "" || p.down {
		p.mu.Unlock()
		return
	}
	p.conns[c] = struct{}{}
	p.names[name]++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		delete(p.conns, c)
	}()

	dialer := net.Dialer{Timeout: 5 * time.Second}
	backend, err := dialer.DialContext(context.Background(), "tcp", to)
	if err != nil {
		return
	}
	defer func() { _ = backend.Close() }()
	if _, err := backend.Write(hello); err != nil {
		return
	}
	busy := func() {}
	if p.Idle > 0 {
		idle := time.AfterFunc(p.Idle, func() { _ = c.Close(); _ = backend.Close() })
		defer idle.Stop()
		busy = func() { idle.Reset(p.Idle) }
	}
	go func() {
		_, _ = io.Copy(backend, noticing{c, busy})
		_ = backend.Close()
	}()
	_, _ = io.Copy(c, noticing{backend, busy})
}

// noticing says so whenever something has been read.
type noticing struct {
	io.Reader
	say func()
}

func (n noticing) Read(b []byte) (int, error) {
	k, err := n.Reader.Read(b)
	if k > 0 {
		n.say()
	}
	return k, err
}

// nameIn reads the start of a TLS handshake, and returns the name in it and all that was read.
func nameIn(c net.Conn) (name string, read []byte) {
	var all bytes.Buffer
	enough := errors.New("that's all it takes")
	_ = tls.Server(listening{c, io.TeeReader(c, &all)}, &tls.Config{ //nolint:gosec // there's no handshake
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			name = h.ServerName
			return nil, enough
		},
	}).HandshakeContext(context.Background())
	return name, all.Bytes()
}

// listening is a connection that's only read from.
type listening struct {
	net.Conn
	from io.Reader
}

func (l listening) Read(b []byte) (int, error)  { return l.from.Read(b) }
func (l listening) Write(b []byte) (int, error) { return len(b), nil }
