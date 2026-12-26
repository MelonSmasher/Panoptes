package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/net/html/charset"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

const (
	// udpWait is how long a UDP service gets to answer, and udpTries how often it's asked.
	udpWait  = 2 * time.Second
	udpTries = 2
	maxUDP   = 8 << 10
)

// question is what a UDP service is asked. read returns nil if the answer doesn't make sense.
type question struct {
	send []byte
	read func(answer []byte) *enrichv1.Service
}

// UDP implements scan.Prober.
func (p *Prober) UDP(ctx context.Context, ip netip.Addr, probe enrichv1.UdpProbe) (*enrichv1.Service, error) {
	ctx, cancel := context.WithTimeout(ctx, portLimit)
	defer cancel()
	var q question
	switch probe {
	case enrichv1.UdpProbe_UDP_PROBE_DNS:
		q = askDNS()
	case enrichv1.UdpProbe_UDP_PROBE_NTP:
		q = askNTP()
	case enrichv1.UdpProbe_UDP_PROBE_NETBIOS:
		q = askNetBIOS()
	case enrichv1.UdpProbe_UDP_PROBE_SNMP:
		q = askSNMP()
	case enrichv1.UdpProbe_UDP_PROBE_SSDP:
		q = askSSDP()
	case enrichv1.UdpProbe_UDP_PROBE_MDNS:
		q = askMDNS()
	default:
		return nil, fmt.Errorf("probe: there's no %v", probe)
	}
	to := netip.AddrPortFrom(ip, contract.UDPPort(probe))
	service, err := p.askUDP(ctx, to, q)
	if err == nil && probe == enrichv1.UdpProbe_UDP_PROBE_SSDP {
		service.Upnp = p.description(ctx, ip, service.GetData())
		service.Unfinished = ctx.Err() != nil
	}
	return service, err
}

func (p *Prober) askUDP(ctx context.Context, to netip.AddrPort, q question) (*enrichv1.Service, error) {
	conn, err := p.dialer.UDP(ctx, to)
	if err != nil {
		return nil, err
	}
	conn = guarded(ctx, conn)
	defer func() { _ = conn.Close() }()
	buf := make([]byte, maxUDP)
	var strange []byte // an answer to something else
	for range udpTries {
		give(conn, udpWait)
		if _, err := conn.Write(q.send); err != nil {
			return nil, err
		}
		for {
			n, err := conn.Read(buf)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if errors.Is(err, dial.ErrTooMuch) {
				return &enrichv1.Service{Data: printable(strange)}, nil // that's an answer, if not a useful one
			}
			if err != nil {
				return nil, err
			}
			if s := q.read(buf[:n]); s != nil {
				return s, nil
			}
			strange = append(strange[:0], buf[:n]...)
		}
	}
	if strange != nil {
		return &enrichv1.Service{Data: printable(strange)}, nil
	}
	return nil, dial.ErrSilent
}

// ---------------------------------------------------------------- DNS

const number = `v?([0-9][0-9A-Za-z.]*(?:-(?:alpha|beta|rc)[0-9]+)?)`

var dnsServers = []software{
	sw(`^dnsmasq-(?:pi-hole-v?)?([0-9][0-9A-Za-z.]*)`, "dnsmasq", "thekelleys", "dnsmasq", ""),
	sw(`^unbound ([0-9][0-9.]*)`, "Unbound", "nlnetlabs", "unbound", ""),
	sw(`^powerdns recursor `+number, "PowerDNS Recursor", "powerdns", "recursor", ""),
	sw(`^powerdns authoritative server `+number, "PowerDNS Authoritative Server", "powerdns", "authoritative", ""),
	sw(`^(?:served by )?powerdns[^0-9]*([0-9][0-9.]*)?`, "PowerDNS", "", "", ""), // one of them
	sw(`^coredns-([0-9][0-9.]*)`, "CoreDNS", "coredns.io", "coredns", ""),
	sw(`^knot dns(?: `+number+`)?`, "Knot DNS", "nic", "knot_dns", ""),
	sw(`^microsoft dns ([0-9][0-9.]*)`, "Microsoft DNS", "", "", "Windows"),
	// Patches count, such as 9.11.4-P2, and so do previews, such as 9.11.3-S1. The rest is a distribution's.
	sw(`^(?:bind )?(9\.[0-9][0-9A-Za-z.]*(?:-[PSW][0-9]+)*)`, "ISC BIND", "isc", "bind", ""),
}

// askDNS asks a DNS server for its version. One that doesn't tell still answers.
func askDNS() question {
	q := new(dns.Msg)
	q.SetQuestion("version.bind.", dns.TypeTXT)
	q.Question[0].Qclass = dns.ClassCHAOS
	b, err := q.Pack()
	if err != nil {
		panic(err) // the question is always the same
	}
	return question{b, func(answer []byte) *enrichv1.Service {
		a := new(dns.Msg)
		if a.Unpack(answer) != nil || a.Id != q.Id || !a.Response {
			return nil
		}
		s := &enrichv1.Service{Protocol: "dns", Data: "DNS server\nversion.bind: " + dns.RcodeToString[a.Rcode]}
		for _, r := range a.Answer {
			if t, ok := r.(*dns.TXT); ok {
				text := strings.Join(t.Txt, "")
				s.Data = "DNS server\nversion.bind: " + text
				identify(s, text, dnsServers)
				break
			}
		}
		return s
	}}
}

// askDNSOverTCP asks the same as askDNS.
func askDNSOverTCP(ctx context.Context, s *session) *enrichv1.Service {
	q := askDNS()
	heard := s.exchange(ctx, append(binary.BigEndian.AppendUint16(nil, uint16(len(q.send))), q.send...)) //nolint:gosec // it's short
	if len(heard) < 2 {
		return nil
	}
	return q.read(heard[2:])
}

// askMDNS asks a device for the types of its services. The question says that the answer should
// come back to this address only.
func askMDNS() question {
	q := new(dns.Msg)
	q.SetQuestion("_services._dns-sd._udp.local.", dns.TypePTR)
	q.RecursionDesired = false
	q.Question[0].Qclass |= 1 << 15
	b, err := q.Pack()
	if err != nil {
		panic(err)
	}
	return question{b, func(answer []byte) *enrichv1.Service {
		a := new(dns.Msg)
		if a.Unpack(answer) != nil || !a.Response {
			return nil
		}
		var types []string
		for _, r := range a.Answer {
			if ptr, ok := r.(*dns.PTR); ok {
				types = append(types, strings.TrimSuffix(ptr.Ptr, ".local."))
			}
		}
		slices.Sort(types)
		return &enrichv1.Service{Protocol: "mdns", Data: strings.Join(append([]string{"Services:"}, slices.Compact(types)...), "\n")}
	}}
}

// ---------------------------------------------------------------- NTP

func askNTP() question {
	b := make([]byte, 48)
	b[0] = 4<<3 | 3 // version 4, from a client
	copy(b[40:], "Panoptes")
	return question{b, func(answer []byte) *enrichv1.Service {
		// A server repeats the time that it was sent.
		if len(answer) < 48 || answer[0]&7 != 4 || !bytes.Equal(answer[24:32], b[40:]) {
			return nil
		}
		return &enrichv1.Service{Protocol: "ntp", Data: fmt.Sprintf("NTP\nversion: %d\nstratum: %d", answer[0]>>3&7, answer[1])}
	}}
}

// ---------------------------------------------------------------- NetBIOS

// askNetBIOS asks for the table of a computer's names.
func askNetBIOS() question {
	b := []byte("PN\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CK" + strings.Repeat("A", 30) + "\x00\x00\x21\x00\x01")
	return question{b, func(answer []byte) *enrichv1.Service {
		const header = 12 + 34 + 10 // up to the data
		if len(answer) < header+1 || !bytes.HasPrefix(answer, []byte("PN")) || answer[2]&0x80 == 0 {
			return nil
		}
		n, names := int(answer[header]), answer[header+1:]
		if len(names) < 18*n {
			return nil
		}
		s := &enrichv1.Service{Protocol: "netbios"}
		lines := []string{"NetBIOS"}
		for i := range n {
			e := names[18*i:]
			group := ""
			if e[16]&0x80 != 0 {
				group = " (group)"
			}
			lines = append(lines, fmt.Sprintf("%s <%02x>%s", strings.TrimRight(printable(e[:15]), " \x00"), e[15], group))
		}
		if rest := names[18*n:]; len(rest) >= 6 {
			if mac := net.HardwareAddr(rest[:6]); !bytes.Equal(mac, make([]byte, 6)) { // Samba has none
				lines = append(lines, "MAC: "+mac.String())
			}
		}
		s.Data = strings.Join(lines, "\n")
		return s
	}}
}

// ---------------------------------------------------------------- SNMP

// askSNMP asks for the ID of the SNMPv3 engine, which is how every conversation starts. It
// takes no user, community or password.
func askSNMP() question {
	b := []byte{
		0x30, 0x3a, // the message
		0x02, 0x01, 0x03, // version 3
		0x30, 0x0f, 0x02, 0x02, 0x50, 0x4e, 0x02, 0x03, 0x00, 0xff, 0xe3, 0x04, 0x01, 0x04, 0x02, 0x01, 0x03, // ID, size, reportable, USM
		0x04, 0x10, 0x30, 0x0e, 0x04, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, // nobody in particular
		0x30, 0x12, 0x04, 0x00, 0x04, 0x00, 0xa0, 0x0c, 0x02, 0x02, 0x50, 0x4e, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x00, // get nothing
	}
	return question{b, func(answer []byte) *enrichv1.Service {
		engine, boots, up, ok := snmpEngine(answer)
		if !ok {
			return nil
		}
		s := &enrichv1.Service{Protocol: "snmp", Data: "SNMPv3\nengine ID: " + hex.EncodeToString(engine)}
		if n := len(engine); n >= contract.MinEngineID && n <= contract.MaxEngineID {
			s.SnmpEngine = &enrichv1.SnmpEngine{Id: bytes.Clone(engine), Boots: boots}
			if up > 0 { // some leave out both as long as nobody signs in
				s.SnmpEngine.StartedAt = timestamppb.New(time.Now().Add(-up))
			}
		}
		if len(engine) >= 5 && engine[0]&0x80 != 0 {
			number := binary.BigEndian.Uint32(engine) &^ (1 << 31)
			s.Data += fmt.Sprintf("\nenterprise: %d", number)
			if name := enterprises[number]; name != "" {
				s.Data += " (" + name + ")"
			}
			if number == 8072 {
				s.Product = "net-snmp"
				s.Cpes = []string{cpe("a", "net-snmp", "net-snmp", "")}
			}
		}
		return s
	}}
}

// enterprises are some of the numbers that IANA has given out.
var enterprises = map[uint32]string{
	9: "Cisco", 11: "Hewlett-Packard", 171: "D-Link", 207: "Allied Telesis", 253: "Xerox", 318: "APC", 534: "Eaton", 641: "Lexmark", 674: "Dell",
	1347: "Kyocera", 1588: "Brocade", 1602: "Canon", 1916: "Extreme Networks", 2011: "Huawei", 2435: "Brother", 2636: "Juniper", 4526: "Netgear",
	6574: "Synology", 6876: "VMware", 8072: "net-snmp", 11863: "TP-Link", 12356: "Fortinet", 14823: "Aruba", 14988: "MikroTik", 24681: "QNAP",
	25461: "Palo Alto Networks", 25506: "H3C", 30065: "Arista", 41112: "Ubiquiti",
}

// snmpEngine reads the engine's ID from a report, how often it has started, and for how long it has been running. Only the ID has to
// be there.
func snmpEngine(b []byte) (id []byte, boots uint32, up time.Duration, ok bool) {
	in := cryptobyte.String(b)
	var message, header, parameters, usm, engine cryptobyte.String
	var version int
	if !in.ReadASN1(&message, asn1.SEQUENCE) || !message.ReadASN1Integer(&version) || version != 3 ||
		!message.ReadASN1(&header, asn1.SEQUENCE) || !message.ReadASN1(&parameters, asn1.OCTET_STRING) ||
		!parameters.ReadASN1(&usm, asn1.SEQUENCE) || !usm.ReadASN1(&engine, asn1.OCTET_STRING) {
		return nil, 0, 0, false
	}
	var starts, seconds int64
	if !usm.ReadASN1Integer(&starts) || !usm.ReadASN1Integer(&seconds) || starts < 0 || starts > math.MaxInt32 || seconds < 0 || seconds > math.MaxInt32 {
		return engine, 0, 0, true // RFC 3414 has no other numbers
	}
	return engine, uint32(starts), time.Duration(seconds) * time.Second, true
}

// ---------------------------------------------------------------- SSDP and UPnP

// askSSDP asks a device to announce itself. Some answer from another port than the one that was
// asked, and those can't be heard: a worker's packets go through NAT, which lets in only what
// comes from where it sent something. Eyes hear them.
func askSSDP() question {
	return question{
		[]byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"),
		func(answer []byte) *enrichv1.Service {
			if !bytes.HasPrefix(answer, []byte("HTTP/1.")) {
				return nil
			}
			s := &enrichv1.Service{Protocol: "upnp", Data: banner(answer)}
			identify(s, ssdpHeader(s.GetData(), "server"), []software{
				sw(`miniupnpd`+version, "MiniUPnPd", "miniupnp_project", "miniupnpd", ""),
				sw(`portable sdk for upnp devices`+version, "Portable SDK for UPnP devices", "pupnp_project", "pupnp", ""),
			})
			return s
		},
	}
}

func ssdpHeader(answer, name string) string {
	for _, line := range strings.Split(answer, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), name) {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// description gets the description that an answer points to, if it's on the device itself.
func (p *Prober) description(ctx context.Context, ip netip.Addr, answer string) *enrichv1.Upnp {
	u, err := url.Parse(ssdpHeader(answer, "location"))
	if err != nil || u.Scheme != "http" {
		return nil
	}
	host, err := netip.ParseAddr(u.Hostname())
	if err != nil || host.Unmap() != ip.Unmap() {
		return nil
	}
	port := uint64(80)
	if u.Port() != "" {
		if port, err = strconv.ParseUint(u.Port(), 10, 16); err != nil {
			return nil
		}
	}
	conn, err := p.dialer.TCP(ctx, netip.AddrPortFrom(ip, uint16(port)))
	if err != nil {
		return nil
	}
	doc, err := fetch(guarded(ctx, conn), u.Host, u.RequestURI(), maxFavicon)
	if err != nil || doc.status != http.StatusOK {
		return nil
	}
	return upnpDevice(doc.body)
}

func upnpDevice(b []byte) *enrichv1.Upnp {
	const (
		maxDepth  = 32
		maxTokens = 4096
	)
	if len(b) == 0 || len(b) > maxFavicon {
		return nil
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
		cr, err := charset.NewReaderLabel(label, r)
		if err != nil {
			return nil, err
		}
		return io.LimitReader(cr, maxFavicon), nil
	}
	var (
		stack      []string
		tokens     int
		inDevice   bool
		deviceDone bool
		capture    string
		fields     = map[string]string{}
	)
	for {
		tok, err := d.Token()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return nil
			}
			break
		}
		tokens++
		if tokens > maxTokens {
			return nil
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxDepth {
				return nil
			}
			stack = append(stack, t.Name.Local)
			depth := len(stack)
			switch {
			case depth == 2 && t.Name.Local == "device" && !deviceDone:
				inDevice = true
			case depth == 3 && inDevice:
				switch t.Name.Local {
				case "deviceType", "friendlyName", "manufacturer", "modelName":
					if _, seen := fields[t.Name.Local]; !seen {
						capture = t.Name.Local
					}
				}
			}
		case xml.EndElement:
			depth := len(stack)
			if depth == 0 {
				return nil
			}
			if depth == 3 && inDevice && capture == stack[depth-1] {
				capture = ""
			}
			if depth == 2 && inDevice {
				inDevice, deviceDone, capture = false, true, ""
			}
			stack = stack[:depth-1]
		case xml.CharData:
			if capture != "" && len(fields[capture]) < contract.MaxText*2 {
				rem := contract.MaxText*2 - len(fields[capture])
				if len(t) > rem {
					t = t[:rem]
				}
				fields[capture] += string(t)
			}
		}
	}
	clean := func(s string) string {
		return strings.Join(strings.Fields(contract.Text(s, contract.MaxText)), " ")
	}
	out := &enrichv1.Upnp{
		DeviceType:   clean(fields["deviceType"]),
		Manufacturer: clean(fields["manufacturer"]),
		ModelName:    clean(fields["modelName"]),
		FriendlyName: clean(fields["friendlyName"]),
	}
	if out.GetDeviceType()+out.GetManufacturer()+out.GetModelName()+out.GetFriendlyName() == "" {
		return nil
	}
	return out
}
