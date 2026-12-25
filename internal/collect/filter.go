package collect

import (
	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	etherTypeLLDP = 0x88cc

	portDHCPServer   = 67
	portDHCPClient   = 68
	portNetBIOS      = 137
	portDHCPv6Client = 546
	portDHCPv6Server = 547
	portSSDP         = 1900
	portMDNS         = 5353
)

// A jump is a BPF instruction that may jump to the end of its section: to accept the frame,
// or to drop it.
type jump struct {
	bpf.Instruction
	accept, drop bool
}

// passiveFilter accepts the frames of the protocols that are listened for. searchPort is the
// UDP port that answers to the eye's own searches come to.
func passiveFilter(listen protocols, searchPort uint16) []bpf.Instruction {
	var ports4, ports6 []uint32
	for _, p := range []struct {
		protocol       envelopev1.PassiveProtocol
		ports4, ports6 []uint32
	}{
		{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP, []uint32{portDHCPServer, portDHCPClient}, nil},
		{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6, nil, []uint32{portDHCPv6Client, portDHCPv6Server}},
		{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS, []uint32{portMDNS}, []uint32{portMDNS}},
		{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_SSDP, []uint32{portSSDP, uint32(searchPort)}, []uint32{portSSDP}},
		{envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS, []uint32{portNetBIOS}, nil},
	} {
		if listen[p.protocol] {
			ports4, ports6 = append(ports4, p.ports4...), append(ports6, p.ports6...)
		}
	}

	filter := []bpf.Instruction{bpf.LoadAbsolute{Off: 12, Size: 2}}
	// Each section ends the program, unless the EtherType is another one.
	section := func(etherType uint32, body ...jump) {
		body = append(body, jump{Instruction: bpf.RetConstant{Val: 0}}, jump{Instruction: bpf.RetConstant{Val: maxFrame}})
		filter = append(filter, bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: etherType, SkipTrue: uint8(len(body))}) //nolint:gosec // under 40
		filter = append(filter, link(body)...)
	}
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP] {
		section(unix.ETH_P_ARP, jump{Instruction: bpf.Jump{}, accept: true})
	}
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP] {
		section(etherTypeLLDP, jump{Instruction: bpf.Jump{}, accept: true})
	}
	if len(ports4) > 0 {
		body := []jump{
			{Instruction: bpf.LoadAbsolute{Off: ethernetHeader + 9, Size: 1}},
			{Instruction: bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP}, drop: true},
			{Instruction: bpf.LoadAbsolute{Off: ethernetHeader + 6, Size: 2}},
			{Instruction: bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x1fff}, drop: true}, // a later fragment
			{Instruction: bpf.LoadMemShift{Off: ethernetHeader}},
		}
		section(unix.ETH_P_IP, append(body, eitherPort(bpf.LoadIndirect{Off: ethernetHeader, Size: 2},
			bpf.LoadIndirect{Off: ethernetHeader + 2, Size: 2}, ports4)...)...)
	}
	ndp := listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP]
	if len(ports6) > 0 || ndp {
		const next, first = ethernetHeader + 6, ethernetHeader + ipv6Header
		var body []jump
		if len(ports6) > 0 {
			udp := eitherPort(bpf.LoadAbsolute{Off: first, Size: 2}, bpf.LoadAbsolute{Off: first + 2, Size: 2}, ports6)
			udp = append(udp, jump{Instruction: bpf.Jump{}, drop: true})
			body = append(body,
				jump{Instruction: bpf.LoadAbsolute{Off: next, Size: 1}},
				jump{Instruction: bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_UDP, SkipTrue: uint8(len(udp))}}) //nolint:gosec // under 20
			body = append(body, udp...)
		}
		if ndp {
			body = append(body,
				jump{Instruction: bpf.LoadAbsolute{Off: next, Size: 1}},
				jump{Instruction: bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: unix.IPPROTO_ICMPV6}, drop: true},
				jump{Instruction: bpf.LoadAbsolute{Off: first, Size: 1}},
				jump{Instruction: bpf.JumpIf{Cond: bpf.JumpLessThan, Val: ndpRA}, drop: true},
				jump{Instruction: bpf.JumpIf{Cond: bpf.JumpLessOrEqual, Val: ndpNA}, accept: true})
		}
		section(unix.ETH_P_IPV6, body...)
	}
	if listen[envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP] {
		// What's in the EtherType's place is a length here. An LLC and a SNAP header follow,
		// with Cisco's number and CDP's.
		filter = append(filter,
			bpf.JumpIf{Cond: bpf.JumpGreaterOrEqual, Val: 0x0600, SkipTrue: 5},
			bpf.LoadAbsolute{Off: ethernetHeader, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0xaaaa0300, SkipTrue: 3},
			bpf.LoadAbsolute{Off: ethernetHeader + 4, Size: 4},
			bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: 0x000c2000, SkipTrue: 1},
			bpf.RetConstant{Val: maxFrame})
	}
	return append(filter, bpf.RetConstant{Val: 0})
}

// eitherPort accepts a packet if one of its ports is in the list.
func eitherPort(source, destination bpf.Instruction, ports []uint32) []jump {
	var out []jump
	for _, load := range []bpf.Instruction{source, destination} {
		out = append(out, jump{Instruction: load})
		for _, p := range ports {
			out = append(out, jump{Instruction: bpf.JumpIf{Cond: bpf.JumpEqual, Val: p}, accept: true})
		}
	}
	return out
}

// link fills in how far each jump goes. The last two instructions drop and accept.
func link(body []jump) []bpf.Instruction {
	drop, accept := len(body)-2, len(body)-1
	out := make([]bpf.Instruction, len(body))
	for i, j := range body {
		to := drop
		if j.accept {
			to = accept
		}
		out[i] = j.Instruction
		if !j.accept && !j.drop {
			continue
		}
		skip := to - i - 1
		switch in := j.Instruction.(type) {
		case bpf.JumpIf:
			in.SkipTrue = uint8(skip) //nolint:gosec // sections are under 40 long
			out[i] = in
		case bpf.Jump:
			in.Skip = uint32(skip) //nolint:gosec // as above
			out[i] = in
		}
	}
	return out
}
