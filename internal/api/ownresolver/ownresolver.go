// Package ownresolver asks the DNS servers that this server itself is set up with what an address is called, or which addresses a
// name has. It never sends anything to these addresses, or to anybody else.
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
	return first(ctx, r.File, "the name of an address", func(ctx context.Context, at *net.Resolver) ([]string, error) { return at.LookupAddr(ctx, ip.String()) })
}

// Addresses returns the addresses of a full name, which can be none. The error is ErrNone if there's nobody to ask.
func (r Resolver) Addresses(ctx context.Context, name string) ([]netip.Addr, error) {
	return first(ctx, r.File, "the addresses of a name", func(ctx context.Context, at *net.Resolver) ([]netip.Addr, error) { return addresses(ctx, at, name) })
}

func addresses(ctx context.Context, at *net.Resolver, name string) ([]netip.Addr, error) {
	// With a dot at the end, no domain of this server's own is tried behind it.
	all, err := at.LookupNetIP(ctx, "ip", strings.TrimSuffix(name, ".")+".")
	for i := range all {
		all[i] = all[i].Unmap()
	}
	return all, err
}

// first asks the servers in a file one after the other, until one has answered.
func first[T any](ctx context.Context, file, what string, ask func(context.Context, *net.Resolver) ([]T, error)) ([]T, error) {
	servers, err := read(file)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	var last error
	for _, server := range servers {
		var found []T
		found, last = ask(ctx, only(server))
		if none := (*net.DNSError)(nil); errors.As(last, &none) && none.IsNotFound {
			return nil, nil
		}
		if last == nil {
			return found, nil
		}
	}
	return nil, fmt.Errorf("asking DNS for %s: %w", what, last)
}

// only has Go's own resolver ask one server. That one would choose servers by itself, and fall back to this computer if
// there are none, so whatever it wants to connect to, it gets this one.
func only(server netip.AddrPort) *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, server.String())
	}}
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
