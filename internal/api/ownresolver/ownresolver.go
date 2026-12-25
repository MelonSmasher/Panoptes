// Package ownresolver asks the DNS servers that this server itself is set up with what an address is called. It never
// sends anything to the address, or to anybody else.
package ownresolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
)

// longest is how long an answer may take.
const longest = 2 * time.Second

// File is where the system says which DNS servers it uses.
const File = "/etc/resolv.conf"

// ErrNone means that this server isn't set up with any DNS server.
var ErrNone = errors.New("this server has no DNS server")

// Resolver asks the servers in a file. Nothing is asked until somebody calls Names.
type Resolver struct{ File string }

// Names returns what an address is called, which can be nothing. The error is ErrNone if there's nobody to ask.
func (r Resolver) Names(ctx context.Context, ip netip.Addr) ([]string, error) {
	servers, err := read(r.File)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	var last error
	for _, server := range servers {
		var names []string
		names, last = ask(ctx, server, ip)
		if none := (*net.DNSError)(nil); errors.As(last, &none) && none.IsNotFound {
			return nil, nil
		}
		if last == nil {
			return names, nil
		}
	}
	return nil, fmt.Errorf("asking DNS for the name of an address: %w", last)
}

// ask has Go's own resolver ask one server. That one would choose servers by itself, and fall back to this computer if
// there are none, so whatever it wants to connect to, it gets this one.
func ask(ctx context.Context, server netip.AddrPort, ip netip.Addr) ([]string, error) {
	resolver := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.String())
	}}
	return resolver.LookupAddr(ctx, ip.String())
}

// most is how many servers the system asks as well.
const most = 3

// read returns the DNS servers in a file like resolv.conf.
func read(file string) (servers []netip.AddrPort, err error) {
	raw, err := os.ReadFile(file) //nolint:gosec // it's File, apart from tests
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNone
	}
	if err != nil {
		return nil, fmt.Errorf("reading which DNS servers there are: %w", err)
	}
	for line := range strings.Lines(string(raw)) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" || len(servers) == most {
			continue
		}
		if ip, err := netip.ParseAddr(f[1]); err == nil {
			servers = append(servers, netip.AddrPortFrom(ip, 53))
		}
	}
	if len(servers) == 0 {
		return nil, ErrNone
	}
	return servers, nil
}
