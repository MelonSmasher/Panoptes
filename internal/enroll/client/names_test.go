package client

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// The names behind one port don't exist, and a TLS handshake has no name if it's to an address. So in these tests, every name under
// panoptes.example.com is this host. All others are looked up as ever.
func init() {
	conn, err := (&net.ListenConfig{}).ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	system := net.DefaultResolver
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			m.Response, m.RecursionAvailable, m.Additionals = true, true, nil
			answer := func(ip netip.Addr) {
				head := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 60}
				if q.Type == dnsmessage.TypeA && ip.Is4() {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.AResource{A: ip.As4()}})
				} else if q.Type == dnsmessage.TypeAAAA && ip.Is6() {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: head, Body: &dnsmessage.AAAAResource{AAAA: ip.As16()}})
				}
			}
			if name := q.Name.String(); strings.HasSuffix(name, ".panoptes.example.com.") {
				answer(netip.MustParseAddr("127.0.0.1"))
			} else {
				found, err := system.LookupNetIP(context.Background(), "ip", strings.TrimSuffix(name, "."))
				if err != nil {
					m.RCode = dnsmessage.RCodeNameError
				}
				for _, ip := range found {
					answer(ip.Unmap())
				}
			}
			if out, err := m.Pack(); err == nil {
				_, _ = conn.WriteTo(out, from)
			}
		}
	}()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
	}}
}
