package main

import (
	"context"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// serveWeb serves a page on port 80, as an nginx would.
func (h *host) serveWeb(ctx context.Context) error {
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", netip.AddrPortFrom(h.ip.Addr(), 80).String())
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: webPage(h.web), ReadHeaderTimeout: 5 * time.Second}
	context.AfterFunc(ctx, func() { _ = srv.Close() })
	return srv.Serve(ln)
}

func webPage(title string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.28.0")
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, "<!doctype html><title>%s</title><p>Sign in</p>", html.EscapeString(title))
	})
}

// contacts counts the packets that others have sent to this host, by sender. What's sent to a
// closed port counts too.
type contacts struct {
	mu   sync.Mutex
	from map[netip.Addr]int
}

func (c *contacts) add(from netip.Addr) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.from == nil {
		c.from = map[netip.Addr]int{}
	}
	c.from[from.Unmap()]++
}

func (c *contacts) count(from netip.Addr) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.from[from]
}

// listen returns what counts the packets of one protocol, tcp or udp. A raw socket gets a copy of
// each one, before anything decides whether somebody wants it.
func (c *contacts) listen(protocol string) func(context.Context) error {
	return func(ctx context.Context) error {
		conn, err := new(net.ListenConfig).ListenPacket(ctx, "ip4:"+protocol, "0.0.0.0")
		if err != nil {
			return err
		}
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		for b := make([]byte, 128); ; {
			_, from, err := conn.ReadFrom(b)
			if err != nil {
				return err
			}
			if a, ok := from.(*net.IPAddr); ok {
				if ip, ok := netip.AddrFromSlice(a.IP); ok {
					c.add(ip)
				}
			}
		}
	}
}
