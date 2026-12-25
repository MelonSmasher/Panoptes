package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"
)

// Services say that they're there when somebody asks, and every now and then besides.
const announceEvery = 20 * time.Second

var (
	mdnsGroup = netip.MustParseAddrPort("224.0.0.251:5353")
	ssdpGroup = netip.MustParseAddrPort("239.255.255.250:1900")
)

// listenGroup opens a UDP socket that hears what's sent to a multicast group.
func (h *host) listenGroup(ctx context.Context, group netip.AddrPort) (*net.UDPConn, error) {
	conn, err := h.listen(ctx, fmt.Sprint(group.Port()))
	if err != nil {
		return nil, err
	}
	iface, err := net.InterfaceByName(h.iface)
	if err != nil {
		return nil, err
	}
	p := ipv4.NewPacketConn(conn)
	if err := p.JoinGroup(iface, &net.UDPAddr{IP: group.Addr().AsSlice()}); err != nil {
		return nil, err
	}
	if err := p.SetMulticastInterface(iface); err != nil {
		return nil, err
	}
	return conn, p.SetMulticastTTL(255)
}

// serve answers what the socket hears, and sends the announcement to the group.
func serve(ctx context.Context, conn *net.UDPConn, group netip.AddrPort, announcement []byte, answer func(question []byte) (reply []byte, toAll bool)) error {
	go func() {
		for ctx.Err() == nil {
			_, _ = conn.WriteToUDPAddrPort(announcement, group) // it fails while the host is off the network
			select {
			case <-ctx.Done():
			case <-time.After(announceEvery):
			}
		}
	}()
	buf := make([]byte, 9000)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return err
		}
		reply, toAll := answer(buf[:n])
		if reply == nil {
			continue
		}
		if toAll {
			from = group
		}
		_, _ = conn.WriteToUDPAddrPort(reply, from)
	}
}

// mdnsRecords is everything that this host says with mDNS: its name, and its service.
func (h *host) mdnsRecords() ([]byte, error) {
	name, kind := h.name+".local.", h.mdns.kind+".local."
	instance := strings.ReplaceAll(h.mdns.label, " ", `\ `) + "." + kind
	header := func(name string, t uint16, unique bool) dns.RR_Header {
		class := uint16(dns.ClassINET)
		if unique {
			class |= 1 << 15 // it replaces what was known
		}
		return dns.RR_Header{Name: name, Rrtype: t, Class: class, Ttl: 120}
	}
	m := new(dns.Msg)
	m.Response, m.Authoritative = true, true
	m.Answer = []dns.RR{
		&dns.PTR{Hdr: header("_services._dns-sd._udp.local.", dns.TypePTR, false), Ptr: kind},
		&dns.PTR{Hdr: header(kind, dns.TypePTR, false), Ptr: instance},
		&dns.SRV{Hdr: header(instance, dns.TypeSRV, true), Port: h.mdns.port, Target: name},
		&dns.TXT{Hdr: header(instance, dns.TypeTXT, true), Txt: []string{"note=made up"}},
		&dns.A{Hdr: header(name, dns.TypeA, true), A: h.ip.Addr().AsSlice()},
	}
	return m.Pack()
}

func (h *host) serveMDNS(ctx context.Context) error {
	conn, err := h.listenGroup(ctx, mdnsGroup)
	if err != nil {
		return err
	}
	all, err := h.mdnsRecords()
	if err != nil {
		return err
	}
	return serve(ctx, conn, mdnsGroup, all, func(question []byte) ([]byte, bool) {
		m := new(dns.Msg)
		if err := m.Unpack(question); err != nil || m.Response {
			return nil, false
		}
		for _, q := range m.Question {
			switch strings.ToLower(q.Name) {
			case "_services._dns-sd._udp.local.", h.mdns.kind + ".local.":
				return all, true
			}
		}
		return nil, false
	})
}

// ssdpMessage is what this host says with SSDP, as an answer or an announcement.
func (h *host) ssdpMessage(start string, kindHeader string, more ...string) []byte {
	lines := append([]string{
		start,
		"CACHE-CONTROL: max-age=1800",
		fmt.Sprintf("LOCATION: http://%s/description.xml", netip.AddrPortFrom(h.ip.Addr(), h.ssdp.port)),
		"SERVER: " + h.ssdp.label,
		kindHeader + ": " + h.ssdp.kind,
		fmt.Sprintf("USN: uuid:00000000-0000-4000-8000-%x::%s", []byte(h.mac), h.ssdp.kind),
	}, more...)
	return []byte(strings.Join(lines, "\r\n") + "\r\n\r\n")
}

func (h *host) serveSSDP(ctx context.Context) error {
	conn, err := h.listenGroup(ctx, ssdpGroup)
	if err != nil {
		return err
	}
	alive := h.ssdpMessage("NOTIFY * HTTP/1.1", "NT", "HOST: 239.255.255.250:1900", "NTS: ssdp:alive")
	answer := h.ssdpMessage("HTTP/1.1 200 OK", "ST", "EXT:")
	return serve(ctx, conn, ssdpGroup, alive, func(question []byte) ([]byte, bool) {
		if !strings.HasPrefix(string(question), "M-SEARCH ") {
			return nil, false
		}
		return answer, false
	})
}
