package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/mdlayher/packet"
	"golang.org/x/sys/unix"
)

// message is a DHCPv4 message, as both sides here send them.
func message(op layers.DHCPOp, xid uint32, client net.HardwareAddr, yours netip.Addr, options ...layers.DHCPOption) ([]byte, error) {
	m := &layers.DHCPv4{
		Operation: op, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, Xid: xid, Flags: 0x8000, // answer to everyone
		ClientIP: net.IPv4zero, YourClientIP: net.IPv4zero, NextServerIP: net.IPv4zero, RelayAgentIP: net.IPv4zero,
		ClientHWAddr: client, Options: append(options, layers.NewDHCPOption(layers.DHCPOptEnd, nil)),
	}
	if yours.IsValid() {
		m.YourClientIP = yours.AsSlice()
	}
	buf := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func kind(t layers.DHCPMsgType) layers.DHCPOption {
	return layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(t)})
}

func option(m *layers.DHCPv4, t layers.DHCPOpt) []byte {
	for _, o := range m.Options {
		if o.Type == t {
			return o.Data
		}
	}
	return nil
}

func read(payload []byte) (*layers.DHCPv4, layers.DHCPMsgType, bool) {
	m := &layers.DHCPv4{}
	if err := m.DecodeFromBytes(payload, gopacket.NilDecodeFeedback); err != nil {
		return nil, 0, false
	}
	t := option(m, layers.DHCPOptMessageType)
	if len(t) != 1 {
		return nil, 0, false
	}
	return m, layers.DHCPMsgType(t[0]), true
}

var everyone = netip.MustParseAddr("255.255.255.255")

// frame puts a client's message into a broadcast frame from 0.0.0.0. A UDP socket would send
// it from an address of another interface.
func frame(client net.HardwareAddr, message []byte) ([]byte, error) {
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4zero, DstIP: everyone.AsSlice()}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		return nil, err
	}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: client, DstMAC: layers.EthernetBroadcast, EthernetType: layers.EthernetTypeIPv4}, ip, udp, gopacket.Payload(message))
	return buf.Bytes(), err
}

// unframe returns the UDP payload of a frame that's meant for a DHCP client.
func unframe(b []byte) ([]byte, bool) {
	p := gopacket.NewPacket(b, layers.LayerTypeEthernet, gopacket.NoCopy)
	udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok || udp.DstPort != 68 {
		return nil, false
	}
	return udp.Payload, true
}

// asks is what the client wants to know, in an order that tells what kind of client it is.
var asks = layers.NewDHCPOption(layers.DHCPOptParamsRequest, []byte{1, 3, 6, 15, 119, 252})

// getAddress asks a DHCP server for an address, and takes it.
func (h *host) getAddress(ctx context.Context) error {
	iface, err := net.InterfaceByName(h.iface)
	if err != nil {
		return err
	}
	conn, err := packet.Listen(iface, packet.Raw, unix.ETH_P_IP, nil)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	xid := binary.BigEndian.Uint32(h.mac[2:])
	name := layers.NewDHCPOption(layers.DHCPOptHostname, []byte(h.name))
	// ask sends a message, and waits for an answer of a certain type.
	ask := func(want layers.DHCPMsgType, options ...layers.DHCPOption) (*layers.DHCPv4, error) {
		b, err := message(layers.DHCPOpRequest, xid, h.mac, netip.Addr{}, append(options, name, asks)...)
		if err != nil {
			return nil, err
		}
		if b, err = frame(h.mac, b); err != nil {
			return nil, err
		}
		if _, err := conn.WriteTo(b, &packet.Addr{HardwareAddr: layers.EthernetBroadcast}); err != nil {
			return nil, err
		}
		if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			return nil, err
		}
		buf := make([]byte, 1500)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return nil, err
			}
			if payload, ok := unframe(buf[:n]); ok {
				if m, t, ok := read(payload); ok && t == want && m.Xid == xid {
					return m, nil
				}
			}
		}
	}
	return retry(ctx, func() error {
		offer, err := ask(layers.DHCPMsgTypeOffer, kind(layers.DHCPMsgTypeDiscover))
		if err != nil {
			return err
		}
		server := option(offer, layers.DHCPOptServerID)
		ack, err := ask(layers.DHCPMsgTypeAck, kind(layers.DHCPMsgTypeRequest),
			layers.NewDHCPOption(layers.DHCPOptRequestIP, offer.YourClientIP.To4()), layers.NewDHCPOption(layers.DHCPOptServerID, server))
		if err != nil {
			return err
		}
		ip, ok := netip.AddrFromSlice(ack.YourClientIP.To4())
		mask := option(ack, layers.DHCPOptSubnetMask)
		if !ok || len(mask) != 4 {
			return errors.New("the server's answer has no address and mask")
		}
		ones, _ := net.IPMask(mask).Size()
		h.ip = netip.PrefixFrom(ip, ones)
		return h.addAddress(h.ip)
	})
}

// serveDHCP gives everyone who asks the same address: there's one client here.
func (h *host) serveDHCP(ctx context.Context) error {
	conn, err := h.listen(ctx, "67")
	if err != nil {
		return err
	}
	first := h.ip.Masked().Addr().As4()
	first[3] += 50
	own := h.ip.Addr().As4()
	buf := make([]byte, 1500)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		m, t, ok := read(buf[:n])
		if !ok {
			continue
		}
		answer := layers.DHCPMsgTypeOffer
		switch t {
		case layers.DHCPMsgTypeDiscover:
		case layers.DHCPMsgTypeRequest:
			answer = layers.DHCPMsgTypeAck
		default:
			continue
		}
		b, err := message(layers.DHCPOpReply, m.Xid, m.ClientHWAddr, netip.AddrFrom4(first), kind(answer),
			layers.NewDHCPOption(layers.DHCPOptServerID, own[:]),
			layers.NewDHCPOption(layers.DHCPOptLeaseTime, []byte{0, 0, 14, 16}), // an hour
			layers.NewDHCPOption(layers.DHCPOptSubnetMask, net.CIDRMask(h.ip.Bits(), 32)),
			layers.NewDHCPOption(layers.DHCPOptRouter, own[:]))
		if err != nil {
			return err
		}
		if _, err := conn.WriteToUDPAddrPort(b, netip.AddrPortFrom(everyone, 68)); err != nil {
			return err
		}
	}
}
