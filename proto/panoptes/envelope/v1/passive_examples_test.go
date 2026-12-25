package envelope

import (
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// passive wraps an event heard on the example VLAN one second after base.
func passive(n uint64, protocol envelopev1.PassiveProtocol, source *envelopev1.PacketSource, fill func(*envelopev1.PassiveEvent)) *envelopev1.Envelope {
	ev := &envelopev1.PassiveEvent{
		Protocol:   protocol,
		Interface:  eyeInterface(),
		ObservedAt: at(time.Second),
		Source:     source,
	}
	fill(ev)
	e := fromEye(n)
	e.Kind = envelopev1.Kind_KIND_PASSIVE
	e.Payload = &envelopev1.Envelope_Passive{Passive: ev}
	return e
}

func from(macAddr, ipAddr string) *envelopev1.PacketSource {
	s := &envelopev1.PacketSource{Mac: mac(macAddr)}
	if ipAddr != "" {
		s.Ip = ip(ipAddr)
	}
	return s
}

func passiveExamples() []example {
	var all []example
	all = append(all, linkExamples()...)
	all = append(all, dhcpExamples()...)
	all = append(all, mdnsExamples()...)
	all = append(all, ssdpExamples()...)
	all = append(all, netbiosExamples()...)
	return all
}

// linkExamples are the protocols that find neighbors: ARP, NDP, LLDP and CDP.
func linkExamples() []example {
	arp := func(n uint64, source *envelopev1.PacketSource, a *envelopev1.ArpEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, source, func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Arp{Arp: a}
		})
	}
	ndp := func(n uint64, source *envelopev1.PacketSource, m *envelopev1.NdpEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP, source, func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Ndp{Ndp: m}
		})
	}
	// LLDP and CDP are heard on the physical port, which has no address space.
	physical := func(e *envelopev1.PassiveEvent) {
		e.Interface = &envelopev1.EyeInterface{Name: "eno1"}
	}
	return []example{
		{
			path: "passive/arp_request.json",
			note: "a host looks for its router, and gives its own address and MAC",
			msg: arp(208, from("02:00:5e:00:00:0a", ""), &envelopev1.ArpEvent{
				Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST,
				SenderMac: mac("02:00:5e:00:00:0a"), SenderIp: ip("192.0.2.10"),
				TargetMac: mac("00:00:00:00:00:00"), TargetIp: ip("192.0.2.1"),
			}),
		},
		{
			path: "passive/arp_announcement.json",
			note: "a host announces its own address",
			msg: arp(200, from("02:00:5e:00:00:0a", ""), &envelopev1.ArpEvent{
				Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST,
				SenderMac: mac("02:00:5e:00:00:0a"), SenderIp: ip("192.0.2.10"),
				TargetMac: mac("00:00:00:00:00:00"), TargetIp: ip("192.0.2.10"),
			}),
		},
		{
			path: "passive/arp_probe.json",
			note: "a host asks whether 192.0.2.14 is free; it doesn't have the address yet",
			msg: arp(201, from("02:00:5e:00:00:0e", ""), &envelopev1.ArpEvent{
				Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST,
				SenderMac: mac("02:00:5e:00:00:0e"), SenderIp: ip("0.0.0.0"),
				TargetMac: mac("00:00:00:00:00:00"), TargetIp: ip("192.0.2.14"),
			}),
		},
		{
			path: "passive/ndp_router_advertisement.json",
			note: "a router that hands out one prefix, and leaves the rest to DHCPv6",
			msg: ndp(202, from("02:00:5e:00:01:01", "fe80::5eff:fe00:101"), &envelopev1.NdpEvent{
				Message: &envelopev1.NdpEvent_RouterAdvertisement{RouterAdvertisement: &envelopev1.NdpRouterAdvertisement{
					RouterLifetimeSeconds: 1800,
					Managed:               true,
					OtherConfig:           true,
					SourceLinkMac:         mac("02:00:5e:00:01:01"),
					Mtu:                   proto.Uint32(1500),
					Prefixes: []*envelopev1.NdpPrefix{{
						Prefix: prefix("2001:db8:0:30::/64"), OnLink: true, Autonomous: true,
						ValidLifetimeSeconds: 86400, PreferredLifetimeSeconds: 14400,
					}},
					DnsServerIps: [][]byte{ip("2001:db8:0:30::1")},
				}},
			}),
		},
		{
			path: "passive/ndp_neighbor_solicitation.json",
			note: "a host looks for its router, and gives its own address and MAC",
			msg: ndp(203, from("02:00:5e:00:00:0a", "2001:db8:0:30::a"), &envelopev1.NdpEvent{
				Message: &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{
					TargetIp: ip("2001:db8:0:30::1"), SourceLinkMac: mac("02:00:5e:00:00:0a"),
				}},
			}),
		},
		{
			path: "passive/ndp_duplicate_address_detection.json",
			note: "a host asks whether an address is free; it doesn't have the address yet",
			msg: ndp(204, from("02:00:5e:00:00:0a", "::"), &envelopev1.NdpEvent{
				Message: &envelopev1.NdpEvent_NeighborSolicitation{NeighborSolicitation: &envelopev1.NdpNeighborSolicitation{
					TargetIp: ip("2001:db8:0:30::b"),
				}},
			}),
		},
		{
			path: "passive/ndp_neighbor_advertisement.json",
			note: "a router answers for its own address",
			msg: ndp(205, from("02:00:5e:00:01:01", "2001:db8:0:30::1"), &envelopev1.NdpEvent{
				Message: &envelopev1.NdpEvent_NeighborAdvertisement{NeighborAdvertisement: &envelopev1.NdpNeighborAdvertisement{
					TargetIp: ip("2001:db8:0:30::1"), TargetLinkMac: mac("02:00:5e:00:01:01"),
					Router: true, Solicited: true, Override: true,
				}},
			}),
		},
		{
			path: "passive/lldp.json",
			note: "the device at the other end of the eye host's cable, on an interface with no address space",
			msg: passive(206, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, from("02:00:5e:00:01:01", ""), func(e *envelopev1.PassiveEvent) {
				physical(e)
				e.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{TtlSeconds: 120, System: lldpRouter()}}
			}),
		},
		{
			path: "passive/cdp.json",
			note: "a phone's advertisement",
			msg: passive(207, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP, from("02:00:5e:00:00:14", ""), func(e *envelopev1.PassiveEvent) {
				physical(e)
				e.Event = &envelopev1.PassiveEvent_Cdp{Cdp: &envelopev1.CdpEvent{TtlSeconds: 180, System: cdpPhone()}}
			}),
		},
	}
}

func dhcpExamples() []example {
	v4 := func(n uint64, source *envelopev1.PacketSource, d *envelopev1.DhcpEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, source, func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: d}
		})
	}
	v6 := func(n uint64, source *envelopev1.PacketSource, d *envelopev1.Dhcpv6Event) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6, source, func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Dhcpv6{Dhcpv6: d}
		})
	}
	// DUIDs of type 3, for Ethernet: just a MAC address.
	clientDUID := append([]byte{0, 3, 0, 1}, mac("02:00:5e:00:00:0a")...)
	serverDUID := append([]byte{0, 3, 0, 1}, mac("02:00:5e:00:01:01")...)
	return []example{
		{
			path: "passive/dhcp_request.json",
			note: "a client takes an offer, and so names the server that made it; it doesn't have the address yet",
			msg: v4(210, from("02:00:5e:00:00:0a", "0.0.0.0"), &envelopev1.DhcpEvent{
				Type:                 envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
				TransactionId:        0x1a2b3c4d,
				ClientMac:            mac("02:00:5e:00:00:0a"),
				ServerIp:             ip("192.0.2.1"),
				RequestedIp:          ip("192.0.2.10"),
				Hostname:             proto.String("desk-12"),
				Fqdn:                 proto.String("desk-12.example.com"),
				VendorClass:          proto.String("example-dhcp-1.0"),
				ClientId:             append([]byte{1}, mac("02:00:5e:00:00:0a")...),
				ParameterRequestList: []uint32{1, 3, 6, 15, 119, 252},
			}),
		},
		{
			path: "passive/dhcp_rebind.json",
			note: "a client asks to keep the address it already uses",
			msg: v4(214, from("02:00:5e:00:00:0a", "192.0.2.10"), &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
				TransactionId: 0x1a2b3c4f,
				ClientMac:     mac("02:00:5e:00:00:0a"),
				ClientIp:      ip("192.0.2.10"),
			}),
		},
		{
			path: "passive/dhcp_release.json",
			note: "a client gives up the address it used",
			msg: v4(215, from("02:00:5e:00:00:0a", "192.0.2.10"), &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_RELEASE,
				TransactionId: 0x1a2b3c50,
				ClientMac:     mac("02:00:5e:00:00:0a"),
				ClientIp:      ip("192.0.2.10"),
				ServerIp:      ip("192.0.2.1"),
			}),
		},
		{
			path: "passive/dhcp_ack_relayed.json",
			note: "a server's answer that came through a relay: the packet's source isn't the server",
			msg: v4(211, from("02:00:5e:00:01:01", "192.0.2.1"), &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK,
				TransactionId: 0x1a2b3c4e,
				ClientMac:     mac("02:00:5e:00:00:0b"),
				ClientIp:      ip("192.0.2.11"),
				YourIp:        ip("192.0.2.11"),
				RelayIp:       ip("192.0.2.1"),
				ServerIp:      ip("198.51.100.53"),
				LeaseSeconds:  proto.Uint32(86400),
				RouterIps:     [][]byte{ip("192.0.2.1")},
				DnsServerIps:  [][]byte{ip("198.51.100.53"), ip("198.51.100.54")},
				DomainName:    proto.String("example.com"),
			}),
		},
		{
			path: "passive/dhcpv6_request.json",
			note: "a client asks for an address and a prefix",
			msg: v6(212, from("02:00:5e:00:00:0a", "fe80::5eff:fe00:a"), &envelopev1.Dhcpv6Event{
				Type:              envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REQUEST,
				TransactionId:     0x5e0001,
				ClientDuid:        clientDUID,
				ServerDuid:        serverDUID,
				Addresses:         []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8:0:30::10a")}},
				Prefixes:          []*envelopev1.Dhcpv6Prefix{{Prefix: prefix("2001:db8:0:100::/56")}},
				Fqdn:              proto.String("desk-12.example.com"),
				VendorClasses:     []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 32473, Classes: []string{"example-dhcp-1.0"}}},
				OptionRequestList: []uint32{23, 24},
			}),
		},
		{
			path: "passive/dhcpv6_renew.json",
			note: "a client asks to keep the address it already uses, heard straight from the client",
			msg: v6(216, from("02:00:5e:00:00:0a", "fe80::5eff:fe00:a"), &envelopev1.Dhcpv6Event{
				Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW,
				TransactionId: 0x5e0002,
				ClientDuid:    clientDUID,
				ServerDuid:    serverDUID,
				Addresses:     []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8:0:30::10a")}},
			}),
		},
		{
			path: "passive/dhcpv6_renew_relayed.json",
			note: "the same message as a relay passes it on: the packet's source is the relay, not the client",
			msg: v6(217, from("02:00:5e:00:01:01", "2001:db8:0:30::1"), &envelopev1.Dhcpv6Event{
				Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW,
				TransactionId: 0x5e0002,
				ClientDuid:    clientDUID,
				ServerDuid:    serverDUID,
				Addresses:     []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8:0:30::10a")}},
				RelayLinkIp:   ip("2001:db8:0:30::1"),
				RelayPeerIp:   ip("fe80::5eff:fe00:a"),
			}),
		},
		{
			path: "passive/dhcpv6_reply_relayed.json",
			note: "a server's answer from inside a relay's message",
			msg: v6(213, from("02:00:5e:00:01:01", "2001:db8:0:30::1"), &envelopev1.Dhcpv6Event{
				Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REPLY,
				TransactionId: 0x5e0001,
				ClientDuid:    clientDUID,
				ServerDuid:    serverDUID,
				Addresses: []*envelopev1.Dhcpv6Address{{
					Ip: ip("2001:db8:0:30::10a"), PreferredLifetimeSeconds: 3600, ValidLifetimeSeconds: 7200,
				}},
				Prefixes: []*envelopev1.Dhcpv6Prefix{{
					Prefix: prefix("2001:db8:0:100::/56"), PreferredLifetimeSeconds: 3600, ValidLifetimeSeconds: 7200,
				}},
				DnsServerIps: [][]byte{ip("2001:db8::53")},
				RelayLinkIp:  ip("2001:db8:0:30::1"),
				RelayPeerIp:  ip("fe80::5eff:fe00:a"),
			}),
		},
	}
}

func mdnsExamples() []example {
	const (
		instance = `Front\ Desk._ipp._tcp.local.`
		host     = "printer-1.local."
	)
	mdns := func(n uint64, source *envelopev1.PacketSource, m *envelopev1.MdnsEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, source, func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Mdns{Mdns: m}
		})
	}
	message := func(m *envelopev1.MdnsMessage) *envelopev1.MdnsEvent {
		return &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Message{Message: m}}
	}
	printer := from("02:00:5e:00:00:1e", "192.0.2.30")
	return []example{
		{
			path: "passive/mdns_response.json",
			note: "a printer's service, with the records that say where it is",
			msg: mdns(220, printer, message(&envelopev1.MdnsMessage{
				Response: true,
				Records: []*envelopev1.MdnsRecord{
					{
						Name: "_ipp._tcp.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR,
						Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, TtlSeconds: 4500,
						Data: &envelopev1.MdnsRecord_Ptr{Ptr: instance},
					},
					{
						Name: instance, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV,
						Section: envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL, TtlSeconds: 120, CacheFlush: true,
						Data: &envelopev1.MdnsRecord_Srv{Srv: &envelopev1.MdnsSrv{Priority: 1, Weight: 2, Port: 631, Target: host}},
					},
					{
						Name: instance, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_TXT,
						Section: envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL, TtlSeconds: 4500, CacheFlush: true,
						Data: &envelopev1.MdnsRecord_Txt{Txt: &envelopev1.MdnsTxt{Entries: []*envelopev1.MdnsTxtEntry{
							{Key: "ty", Value: []byte("Example Printer")},
							{Key: "note", Value: []byte{}}, // "note="
							{Key: "Duplex"},                // no "=" at all
						}}},
					},
					{
						Name: host, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_A,
						Section: envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL, TtlSeconds: 120, CacheFlush: true,
						Data: &envelopev1.MdnsRecord_Ip{Ip: ip("192.0.2.30")},
					},
					{
						// Its data isn't one of the types that are sent.
						Name: host, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_NSEC,
						Section: envelopev1.MdnsSection_MDNS_SECTION_ADDITIONAL, TtlSeconds: 120, CacheFlush: true,
					},
				},
			})),
		},
		{
			path: "passive/mdns_query.json",
			note: "a host looks for printers; the answer it lists is one it already knows, not its own",
			msg: mdns(221, from("02:00:5e:00:00:0a", "192.0.2.10"), message(&envelopev1.MdnsMessage{
				Questions: []*envelopev1.MdnsQuestion{{Name: "_ipp._tcp.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR}},
				Records: []*envelopev1.MdnsRecord{{
					Name: "_ipp._tcp.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR,
					Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, TtlSeconds: 4000,
					Data: &envelopev1.MdnsRecord_Ptr{Ptr: instance},
				}},
			})),
		},
		{
			path: "passive/mdns_goodbye.json",
			note: "the printer withdraws its service",
			msg: mdns(222, printer, message(&envelopev1.MdnsMessage{
				Response: true,
				Records: []*envelopev1.MdnsRecord{{
					Name: "_ipp._tcp.local.", Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_PTR,
					Section: envelopev1.MdnsSection_MDNS_SECTION_ANSWER, TtlSeconds: 0,
					Data: &envelopev1.MdnsRecord_Ptr{Ptr: instance},
				}},
			})),
		},
		{
			path: "passive/mdns_unanswered.json",
			note: "the printer left without a goodbye, and four queries went unanswered",
			msg: mdns(223, nil, &envelopev1.MdnsEvent{Report: &envelopev1.MdnsEvent_Unanswered{Unanswered: &envelopev1.MdnsUnanswered{
				Name:        instance,
				Type:        envelopev1.DnsRecordType_DNS_RECORD_TYPE_SRV,
				LastHeardAt: at(-119 * time.Second),
				TtlSeconds:  120,
				QueriedAt: []*timestamppb.Timestamp{
					at(-23 * time.Second), at(-17 * time.Second), at(-11 * time.Second), at(-5 * time.Second),
				},
			}}}),
		},
	}
}

func ssdpExamples() []example {
	const usn = "uuid:00000000-0000-4000-8000-000000000001::urn:schemas-upnp-org:device:MediaRenderer:1"
	ssdp := func(n uint64, s *envelopev1.SsdpEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, from("02:00:5e:00:00:28", "192.0.2.40"), func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Ssdp{Ssdp: s}
		})
	}
	return []example{
		{
			path: "passive/ssdp_alive.json",
			note: "an announcement",
			msg: ssdp(230, &envelopev1.SsdpEvent{
				Type:             envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY,
				NotifySubtype:    envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE.Enum(),
				NotificationType: proto.String("urn:schemas-upnp-org:device:MediaRenderer:1"),
				Usn:              proto.String(usn),
				Server:           proto.String("ExampleOS/1.0 UPnP/1.1 ExamplePlayer/2.0"),
				Location:         proto.String("http://192.0.2.40:49152/description.xml"),
				MaxAgeSeconds:    proto.Uint32(1800),
			}),
		},
		{
			path: "passive/ssdp_byebye.json",
			note: "the end of the announcement in ssdp_alive.json, which only the USN ties to it",
			msg: ssdp(231, &envelopev1.SsdpEvent{
				Type:             envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY,
				NotifySubtype:    envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE.Enum(),
				NotificationType: proto.String("urn:schemas-upnp-org:device:MediaRenderer:1"),
				Usn:              proto.String(usn),
			}),
		},
		{
			path: "passive/ssdp_search_response.json",
			note: "an answer to the eye's own search",
			msg: ssdp(232, &envelopev1.SsdpEvent{
				Type:          envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE,
				SearchTarget:  proto.String("urn:schemas-upnp-org:device:MediaRenderer:1"),
				Usn:           proto.String(usn),
				Server:        proto.String("ExampleOS/1.0 UPnP/1.1 ExamplePlayer/2.0"),
				Location:      proto.String("http://192.0.2.40:49152/description.xml"),
				MaxAgeSeconds: proto.Uint32(1800),
			}),
		},
	}
}

func netbiosExamples() []example {
	netbios := func(n uint64, b *envelopev1.NetbiosEvent) *envelopev1.Envelope {
		return passive(n, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, from("02:00:5e:00:00:0a", "192.0.2.10"), func(e *envelopev1.PassiveEvent) {
			e.Event = &envelopev1.PassiveEvent_Netbios{Netbios: b}
		})
	}
	return []example{
		{
			path: "passive/netbios_registration.json",
			note: "a host takes its workstation name",
			msg: netbios(240, &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION,
				Names: []*envelopev1.NetbiosName{{Name: "DESK-12", Suffix: 0x00, Group: proto.Bool(false), Ip: ip("192.0.2.10")}},
			}),
		},
		{
			path: "passive/netbios_query.json",
			note: "a host looks for a file server; the name isn't its own",
			msg: netbios(241, &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY,
				Names: []*envelopev1.NetbiosName{{Name: "FILES-1", Suffix: 0x20}},
			}),
		},
		{
			path: "passive/netbios_node_status.json",
			note: "every name of a host, in answer to the eye",
			msg: netbios(242, &envelopev1.NetbiosEvent{
				Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE,
				Names: []*envelopev1.NetbiosName{
					{Name: "DESK-12", Suffix: 0x00, Group: proto.Bool(false)},
					{Name: "DESK-12", Suffix: 0x20, Group: proto.Bool(false)},
					{Name: "WORKGROUP", Suffix: 0x00, Group: proto.Bool(true)},
				},
				UnitMac: mac("02:00:5e:00:00:0a"),
			}),
		},
	}
}

func gapExamples() []example {
	e := fromEye(250)
	e.Kind = envelopev1.Kind_KIND_GAP
	e.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
		Reason:   envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE,
		LostFrom: at(-2 * time.Hour),
		LostTo:   at(-time.Hour),
		Losses: []*envelopev1.GapLoss{
			{Source: &envelopev1.GapLoss_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Messages: 3},
			{Source: &envelopev1.GapLoss_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP}, Messages: 1204},
		},
		BrokenSnapshotIds: []string{id(90)},
	}}
	return []example{{
		path: "gap.json",
		note: "an hour of data dropped by a full outbox, which broke one snapshot in the middle",
		msg:  e,
	}}
}
