package probe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
)

// recordedAnswer reads one of the files in testdata.
func recordedAnswer(t testing.TB, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("testdata", name+".hex"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// answering returns a server that answers each message with what f returns for it.
func answering(f func(question []byte) []byte) func(net.Conn) {
	return func(c net.Conn) {
		buf := make([]byte, 4096)
		for {
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			if _, err := c.Write(f(buf[:n])); err != nil {
				return
			}
		}
	}
}

// put asks a server on loopback in one way.
func put(t *testing.T, ask func(context.Context, *session) *enrichv1.Service, server func(net.Conn)) *enrichv1.Service {
	t.Helper()
	l := &loopback{t: t}
	s := ask(t.Context(), &session{Prober: New(l), to: listenOn(t, server)})
	if n := l.open.Load(); n != 0 {
		t.Errorf("%d connections are still open", n)
	}
	return s
}

func TestDatabases(t *testing.T) {
	t.Parallel()
	const version = "\x02version\x00"
	mongo := func(list string) func(net.Conn) {
		return answering(func(q []byte) []byte {
			switch {
			case bytes.Contains(q, []byte("buildInfo")):
				return recordedAnswer(t, "mongo-buildinfo")
			case bytes.Contains(q, []byte("listDatabases")):
				return recordedAnswer(t, list)
			}
			return recordedAnswer(t, "mongo-hello")
		})
	}
	always := func(b []byte) func(net.Conn) { return answering(func([]byte) []byte { return b }) }
	info := "# Server\r\nredis_version:7.2.4\r\n%sredis_mode:standalone\r\nos:Linux 6.1.0 x86_64\r\nprocess_id:1\r\nuptime_in_seconds:12\r\n\r\n"
	bulk := func(extra string) []byte {
		text := fmt.Sprintf(info, extra)
		return fmt.Appendf(nil, "$%d\r\n%s\r\n", len(text), text)
	}
	const open, login = enrichv1.Access_ACCESS_OPEN, enrichv1.Access_ACCESS_LOGIN
	for name, c := range map[string]struct {
		ask                        func(context.Context, *session) *enrichv1.Service
		server                     func(net.Conn)
		protocol, product, version string
		access                     enrichv1.Access
	}{
		"MongoDB":             {askMongo, mongo("mongo-list"), "mongodb", "MongoDB", "7.0.50", open},
		"MongoDB with login":  {askMongo, mongo("mongo-list-refused"), "mongodb", "MongoDB", "7.0.50", login},
		"Redis":               {askRedis, always(bulk("")), "redis", "Redis", "7.2.4", open},
		"Redis with password": {askRedis, always([]byte("-NOAUTH Authentication required.\r\n")), "redis", "Redis", "", login},
		"Valkey":              {askRedis, always(bulk("server_name:valkey\r\nvalkey_version:8.1.1\r\n")), "redis", "Valkey", "8.1.1", open},
		"memcached":           {askMemcached, always([]byte("VERSION 1.6.21\r\n")), "memcached", "Memcached", "1.6.21", open},
		"SQL Server":          {askMSSQL, always(recordedAnswer(t, "mssql-prelogin")), "mssql", "Microsoft SQL Server", "16.0.4305", 0},
		"PostgreSQL":          {askPostgres, always([]byte("N")), "postgresql", "", "", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := put(t, c.ask, c.server)
			if s.GetProtocol() != c.protocol || s.GetProduct() != c.product || s.GetVersion() != c.version || s.GetAccess() != c.access {
				t.Errorf("got %v", s)
			}
			for _, fleeting := range []string{"process_id", "uptime", version} {
				if strings.Contains(s.GetData(), fleeting) {
					t.Errorf("the banner has %s", fleeting)
				}
			}
		})
	}
	for name, ask := range map[string]func(context.Context, *session) *enrichv1.Service{
		"mongo": askMongo, "redis": askRedis, "memcached": askMemcached, "mssql": askMSSQL, "postgres": askPostgres,
		"smb": askSMB, "rdp": askRDP, "rtsp": askRTSP, "dns": askDNSOverTCP,
	} {
		t.Run("not "+name, func(t *testing.T) {
			t.Parallel()
			for _, answer := range []string{"HTTP/1.1 400 Bad Request\r\n\r\n", "\x00", strings.Repeat("\xff", 300)} {
				if s := put(t, ask, always([]byte(answer))); s != nil {
					t.Errorf("%.20q: %v", answer, s)
				}
			}
			if s := put(t, ask, func(net.Conn) {}); s != nil {
				t.Errorf("a server that hangs up: %v", s)
			}
		})
	}
}

func TestSMB(t *testing.T) {
	t.Parallel()
	const off, optional, required = enrichv1.SmbSigning_SMB_SIGNING_OFF, enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL, enrichv1.SmbSigning_SMB_SIGNING_REQUIRED
	const names = "computer: LABBOX\ndomain: LABBOX\n"
	// signed is an answer to the offer of SMB 1, with other bits about signing.
	signed := func(mode byte) []byte {
		b := recordedAnswer(t, "smb1-negotiate")
		b[4+32+1+2] = mode
		return b
	}
	for name, c := range map[string]struct {
		newer         bool
		older         []byte
		product, data string // how the data begins
		versions      string
		signing       enrichv1.SmbSigning
	}{
		"new only":                         {true, nil, "Samba smbd", "SMB 3.0.2\nsigning: optional\n" + names, "3.0.2", optional},
		"new only, and it says so":         {true, recordedAnswer(t, "smb1-refused"), "Samba smbd", "SMB 3.0.2\nsigning: optional\n" + names, "3.0.2", optional},
		"both":                             {true, signed(7), "Samba smbd", "SMB 3.0.2\nsigning: optional\n" + names, "1 3.0.2", optional},
		"both, and the old one can't sign": {true, signed(3), "Samba smbd", "SMB 3.0.2\nsigning: optional\n" + names, "1 3.0.2", off},
		"old only":                         {false, signed(3), "", "SMB 1\nsigning: off\ncomputer: LABBOX\ndomain: EXAMPLE", "1", off},
		"old only, signing required":       {false, signed(15), "", "SMB 1\nsigning: required\n", "1", required},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := put(t, askSMB, func(conn net.Conn) {
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					q := buf[:n]
					switch {
					case bytes.Contains(q, []byte("\xffSMB")):
						if c.older == nil {
							return
						}
						_, _ = conn.Write(c.older)
					case !c.newer:
						return // it hangs up on what it doesn't know
					case bytes.Contains(q, []byte("NTLMSSP")):
						_, _ = conn.Write(recordedAnswer(t, "smb-challenge"))
					default:
						_, _ = conn.Write(recordedAnswer(t, "smb-negotiate"))
					}
				}
			})
			if s.GetProtocol() != "smb" || s.GetProduct() != c.product || s.GetOs() != "" || !strings.HasPrefix(s.GetData(), c.data) {
				t.Errorf("got %v", s)
			}
			if got := strings.Join(s.GetSmb().GetVersions(), " "); got != c.versions || s.GetSmb().GetSigning() != c.signing {
				t.Errorf("it takes %s, with signing %v", got, s.GetSmb().GetSigning())
			}
			if strings.Contains(s.GetData(), "\nSMB 1: on") != (c.newer && strings.HasPrefix(c.versions, "1 ")) {
				t.Errorf("the banner is %q", s.GetData())
			}
		})
	}
}

// An answer that breaks off, or that says something about its own size that isn't so.
func FuzzSMB1(f *testing.F) {
	b := must(os.ReadFile("testdata/smb1-negotiate.hex"))
	f.Add(must(hex.DecodeString(strings.Join(strings.Fields(string(b)), ""))))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		for i := range min(len(b), 256) {
			smb1Answer(b[:i])
		}
		a := smb1Answer(b)
		a2 := smb1Answer(b)
		if (a == nil) != (a2 == nil) {
			t.Fatal("nondeterministic smb1Answer")
		}
		if a != nil {
			if a.signing == 0 {
				t.Errorf("%x: it doesn't say what it does about signing", b)
			}
			if *a != *a2 {
				t.Fatalf("nondeterministic smb1Answer: %+v vs %+v", a, a2)
			}
		}
	})
}

// windowsChallenge is what a server says of itself before a login.
func windowsChallenge(computer, domain, dnsName, dnsDomain string, version [4]byte) []byte {
	name := func(id uint16, s string) []byte {
		b := binary.LittleEndian.AppendUint16(nil, id)
		b = binary.LittleEndian.AppendUint16(b, uint16(2*len(s)))
		for _, r := range s {
			b = binary.LittleEndian.AppendUint16(b, uint16(r))
		}
		return b
	}
	info := slices.Concat(name(2, domain), name(1, computer), name(4, dnsDomain), name(3, dnsName), []byte{0, 0, 0, 0})
	b := make([]byte, 56)
	copy(b, "NTLMSSP\x00\x02")
	b[23] = 2 // it has a version
	binary.LittleEndian.PutUint16(b[40:], uint16(len(info)))
	b[44] = 56
	copy(b[48:], version[:])
	return append(b, info...)
}

func TestAWindowsChallenge(t *testing.T) {
	t.Parallel()
	b := windowsChallenge("PC-12", "EXAMPLE", "pc-12.corp.example", "corp.example", [4]byte{10, 0, 0x65, 0x58})
	c := ntlmChallenge(append([]byte("before"), b...))
	if c == nil || *c != (challenge{"PC-12", "EXAMPLE", "pc-12.corp.example", "corp.example", "10.0.22629"}) {
		t.Errorf("got %+v", c)
	}
	b[44] = 200 // past the end
	if c := ntlmChallenge(b); c == nil || c.computer != "" || c.version == "" {
		t.Errorf("got %+v", c)
	}
}

// Where a login comes first, the challenge says what the computer is called and which version it has. No login is
// begun: after that one question, nothing more is sent.
func TestRDPWithALogin(t *testing.T) {
	t.Parallel()
	lasting := func(d time.Duration) tls.Certificate {
		return selfMade(t, func(c *x509.Certificate) { c.NotAfter = c.NotBefore.Add(d) })
	}
	const day = 24 * time.Hour
	eleven := [4]byte{10, 0, 0x67, 0x58} // 22631
	for name, tt := range map[string]struct {
		cert      tls.Certificate
		challenge []byte
		os, data  string
	}{
		"in a domain":        {lasting(3650 * day), windowsChallenge("PC-12", "EXAMPLE", "pc-12.corp.example", "corp.example", eleven), "Windows 10.0.22631", "\ncomputer: PC-12\ndomain: EXAMPLE\ndns name: pc-12.corp.example\ndns domain: corp.example\nversion: 10.0.22631"},
		"in none":            {lasting(182 * day), windowsChallenge("PC-12", "PC-12", "PC-12", "PC-12", eleven), "Windows 10.0.22631", "\nversion: 10.0.22631"},
		"FreeRDP on a Linux": {lasting(1825 * day), windowsChallenge("LABPC", "LABPC", "LABPC", "LABPC", eleven), "", "\nversion: 10.0.22631"},
		"no answer":          {lasting(182 * day), nil, "", "\ncertificate: nas.example"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rest := make(chan []byte, 1)
			s := put(t, askRDP, func(c net.Conn) {
				_, _ = c.Read(make([]byte, 4096))
				answer := recordedAnswer(t, "rdp-negotiation")
				answer[15] = 2
				_, _ = c.Write(answer)
				secure := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{tt.cert}, MinVersion: tls.VersionTLS12})
				question := make([]byte, 4096)
				n, err := secure.Read(question)
				if err != nil || !bytes.Equal(question[:n], credSSP) {
					t.Errorf("it was asked %x, %v", question[:n], err)
				}
				if tt.challenge != nil {
					_, _ = secure.Write(slices.Concat([]byte{0x30, 0x82, 1, 0}, tt.challenge))
				} else {
					_ = secure.Close()
				}
				more, _ := io.ReadAll(secure)
				rest <- more
			})
			if s.GetProtocol() != "rdp" || s.GetOs() != tt.os || !strings.HasPrefix(s.GetData(), "Remote Desktop Protocol\nsecurity: NLA\ncertificate: nas.example") || !strings.HasSuffix(s.GetData(), tt.data) {
				t.Errorf("got %v", s)
			}
			if more := <-rest; len(more) > 0 {
				t.Errorf("after the challenge, it was sent %x", more)
			}
		})
	}
	// Put together by hand from the definition, [MS-CSSP] 2.2.1.
	if want := "3037a003020106a130302e302ca02a0428" + hex.EncodeToString(ntlmHello); hex.EncodeToString(credSSP) != want {
		t.Errorf("it asks with %x, want %s", credSSP, want)
	}
}

func TestRDPAndRTSP(t *testing.T) {
	t.Parallel()
	s := put(t, askRDP, answering(func([]byte) []byte { return recordedAnswer(t, "rdp-negotiation") })) // and then no TLS
	if s.GetProtocol() != "rdp" || !strings.HasSuffix(s.GetData(), "security: TLS") || s.GetSsl() != nil {
		t.Errorf("got %v", s)
	}
	s = put(t, askRTSP, answering(func(q []byte) []byte {
		if !strings.HasPrefix(string(q), "OPTIONS rtsp://127.0.0.1:") {
			t.Errorf("asked %q", q)
		}
		return []byte("RTSP/1.0 200 OK\r\nCSeq: 1\r\nDate: Tue, 01 Dec 2026 12:00:00 GMT\r\nServer: Example Camera/1.0\r\n\r\n")
	}))
	if s.GetProtocol() != "rtsp" || s.GetProduct() != "Example Camera/1.0" || s.GetData() != "RTSP/1.0 200 OK\nCSeq: 1\nServer: Example Camera/1.0" {
		t.Errorf("got %v", s)
	}
}

func TestPortsWithAServiceOfTheirOwn(t *testing.T) {
	t.Parallel()
	seen := map[uint16]bool{}
	for _, l := range usual {
		for _, p := range l.ports {
			if seen[p] {
				t.Errorf("port %d is there twice", p)
			}
			if seen[p] = true; dial.ReadOnly(p) {
				t.Errorf("port %d may only be listened to", p)
			}
		}
	}
	for port, want := range map[uint16]string{443: "tls", 80: "http", 6379: "redis", 27017: "mongodb", 445: "smb", 139: "smb", 53: "dns"} {
		if got := asksFor(port); len(got) != 1 || got[0].what != want {
			t.Errorf("port %d: %v", port, got)
		}
	}
	if len(asksFor(22)) != 0 {
		t.Error("port 22 isn't listened to first")
	}
}

// ---------------------------------------------------------------- UDP

// udpServer answers each packet on loopback with what f returns, if anything.
func udpServer(t *testing.T, f func([]byte) []byte) netip.AddrPort {
	t.Helper()
	c, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			if answer := f(buf[:n]); answer != nil {
				_, _ = c.WriteTo(answer, from)
			}
		}
	}()
	t.Cleanup(func() { _ = c.Close(); <-done })
	return netip.MustParseAddrPort(c.LocalAddr().String())
}

func TestUDPServices(t *testing.T) {
	t.Parallel()
	sameID := func(name string) func([]byte) []byte {
		return func(q []byte) []byte {
			b := recordedAnswer(t, name)
			copy(b, q[:2])
			return b
		}
	}
	always := func(b []byte) func([]byte) []byte { return func([]byte) []byte { return b } }
	for name, c := range map[string]struct {
		ask                              question
		server                           func([]byte) []byte
		protocol, product, version, data string
	}{
		"DNS":     {askDNS(), sameID("dns-version"), "dns", "dnsmasq", "2.90", "DNS server\nversion.bind: dnsmasq-2.90"},
		"mDNS":    {askMDNS(), always(recordedAnswer(t, "mdns-services")), "mdns", "", "", "Services:\n_sftp-ssh._tcp\n_ssh._tcp"},
		"NTP":     {askNTP(), always(recordedAnswer(t, "ntp")), "ntp", "", "", "NTP\nversion: 4\nstratum: 10"},
		"SNMP":    {askSNMP(), always(recordedAnswer(t, "snmp-engine")), "snmp", "net-snmp", "", "SNMPv3\nengine ID: 80001f88804a3a71450b2b2a6b00000000\nenterprise: 8072 (net-snmp)"},
		"NetBIOS": {askNetBIOS(), always(recordedAnswer(t, "netbios-names")), "netbios", "", "", "NetBIOS\nLABBOX <00>\nLABBOX <03>\nLABBOX <20>\n\\x01\\x02__MSBROWSE__\\x02 <01> (group)\nLAB <00> (group)\nLAB <1d>\nLAB <1e> (group)"},
		"SSDP": {askSSDP(), always([]byte("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nDATE: Tue\r\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.3.4\r\n\r\n")),
			"upnp", "MiniUPnPd", "2.3.4", "HTTP/1.1 200 OK\nST: upnp:rootdevice\nSERVER: Linux UPnP/1.1 MiniUPnPd/2.3.4"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := New(&loopback{t: t})
			s, err := p.askUDP(t.Context(), udpServer(t, c.server), c.ask)
			if err != nil {
				t.Fatal(err)
			}
			if s.GetProtocol() != c.protocol || s.GetProduct() != c.product || s.GetVersion() != c.version || s.GetData() != c.data {
				t.Errorf("got %v", s)
			}
			// Something answers, but not that.
			if s, err := p.askUDP(t.Context(), udpServer(t, always([]byte("?!"))), c.ask); err != nil || s.GetProtocol() != "" || s.GetData() != "?!" {
				t.Errorf("a strange answer: %v, %v", s, err)
			}
			asked := make(chan struct{}, 10)
			start := time.Now()
			if _, err := p.askUDP(t.Context(), udpServer(t, func([]byte) []byte { asked <- struct{}{}; return nil }), c.ask); !errors.Is(err, dial.ErrSilent) {
				t.Errorf("no answer: %v", err)
			}
			if len(asked) != udpTries || time.Since(start) > 10*time.Second {
				t.Errorf("it asked %d times", len(asked))
			}
		})
	}
	if _, err := New(&loopback{t: t}).UDP(t.Context(), netip.MustParseAddr("127.0.0.1"), 1000); err == nil {
		t.Error("it knows a probe that there isn't")
	}
}

// The same answer has how often an SNMP engine has started, and for how long it has been running. Some leave that out until somebody signs in.
func TestWhenAnSNMPEngineHasStarted(t *testing.T) {
	t.Parallel()
	real := recordedAnswer(t, "snmp-engine")
	numbers := []byte{2, 1, 1, 2, 1, 5} // the boots and the seconds of the one that was recorded
	with := func(b ...byte) []byte { return bytes.Replace(real, numbers, b, 1) }
	if bytes.Count(real, numbers) != 1 {
		t.Fatal("the recorded answer is another one")
	}
	for name, c := range map[string]struct {
		answer []byte
		boots  uint32
		up     time.Duration // 0: it doesn't say
	}{
		"as it was recorded":   {real, 1, 5 * time.Second},
		"later":                {with(2, 1, 7, 2, 1, 90), 7, 90 * time.Second},
		"it says neither":      {with(2, 1, 0, 2, 1, 0), 0, 0},
		"it doesn't say when":  {with(2, 1, 7, 2, 1, 0), 7, 0},
		"less than nothing":    {with(2, 1, 0xff, 2, 1, 90), 0, 0},
		"something else there": {with(4, 1, 7, 2, 1, 90), 0, 0},
	} {
		before := time.Now()
		e := askSNMP().read(c.answer).GetSnmpEngine()
		if hex.EncodeToString(e.GetId()) != "80001f88804a3a71450b2b2a6b00000000" || e.GetBoots() != c.boots || (e.GetStartedAt() != nil) != (c.up > 0) {
			t.Errorf("%s: %v", name, e)
			continue
		}
		if started := e.GetStartedAt().AsTime(); c.up > 0 && (started.Before(before.Add(-c.up)) || started.After(time.Now().Add(-c.up))) {
			t.Errorf("%s: it started at %s", name, started)
		}
	}
}

// flooded is a connection to a service that says more than anyone wants to know.
type flooded struct{ net.Conn }

func (c flooded) Write(b []byte) (int, error) { return len(b), nil }
func (c flooded) Read([]byte) (int, error)    { return 0, fmt.Errorf("%w: a test", dial.ErrTooMuch) }

type floodedDialer struct{ noDialer }

func (*floodedDialer) UDP(context.Context, netip.AddrPort) (net.Conn, error) {
	a, _ := net.Pipe()
	return flooded{a}, nil
}

// Whoever says too much has answered. It's no reason to call the port untried.
func TestAUDPServiceThatSaysTooMuch(t *testing.T) {
	t.Parallel()
	for _, probe := range contract.UDPProbes() {
		if s, err := New(&floodedDialer{}).UDP(t.Context(), netip.MustParseAddr("192.0.2.10"), probe); err != nil || s == nil || s.GetProtocol() != "" {
			t.Errorf("%v: %v, %v", probe, s, err)
		}
	}
}

func TestUPnPDescriptions(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/desc.xml" {
			t.Errorf("asked for %s", r.URL)
		}
		_, _ = io.WriteString(w, `<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType>
			<friendlyName>Living Room</friendlyName><manufacturer>Example Corp</manufacturer><modelName>Speaker One</modelName></device></root>`)
	}))
	defer server.Close()
	here := netip.MustParseAddr("127.0.0.1")
	l := &loopback{t: t}
	u := New(l).description(t.Context(), here, "HTTP/1.1 200 OK\nLocation: "+server.URL+"/desc.xml")
	if u.GetDeviceType() != "urn:schemas-upnp-org:device:MediaRenderer:1" || u.GetFriendlyName() != "Living Room" || u.GetManufacturer() != "Example Corp" || u.GetModelName() != "Speaker One" {
		t.Errorf("got %v", u)
	}
	before := l.dials.Load()
	for _, location := range []string{"", "http://127.0.0.2/desc.xml", "http://192.0.2.99/x", "http://device.example/x", "https://127.0.0.1/x", "file:///etc/passwd", "http://127.0.0.1:99999/", "%"} {
		if u := New(l).description(t.Context(), here, "LOCATION: "+location); u != nil {
			t.Errorf("%s: %v", location, u)
		}
	}
	if l.dials.Load() != before {
		t.Error("it connected to where it shouldn't")
	}
	bomb := `<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]><root><device><modelName>&b;</modelName></device></root>`
	if u := upnpDevice([]byte(bomb)); len(u.GetModelName()) > 100 {
		t.Errorf("entities are expanded: %v", u)
	}
}

func TestUPnPDeviceHostile(t *testing.T) {
	t.Parallel()
	// With xml.Decoder.Strict=false, deep open tags followed by mismatched close tags scan the open-tag stack linearly on every close tag (O(n^2)).
	unmatched := []byte(strings.Repeat("<a>", 20000) + strings.Repeat("</x>", 20000))
	start := time.Now()
	_ = upnpDevice(unmatched)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("unmatched tags took %v (quadratic XML decoding)", took)
	}
	huge := []byte("<root><device><modelName>" + strings.Repeat("A", 10000) + "</modelName></device></root>")
	if u := upnpDevice(huge); len(u.GetModelName()) > contract.MaxText {
		t.Errorf("modelName is %d bytes, want at most %d", len(u.GetModelName()), contract.MaxText)
	}
	dirty := []byte("<root><device><friendlyName>Bad\x00\x07\xffName</friendlyName></device></root>")
	if u := upnpDevice(dirty); u != nil && (!utf8.ValidString(u.GetFriendlyName()) || strings.ContainsAny(u.GetFriendlyName(), "\x00\x07")) {
		t.Errorf("unclean friendlyName: %q", u.GetFriendlyName())
	}
}

// Every answer there is, to every question.
func FuzzAnswers(f *testing.F) {
	files, err := filepath.Glob("testdata/*.hex")
	if err != nil || len(files) == 0 {
		f.Fatalf("no recorded answers: %v", err)
	}
	for _, file := range files {
		f.Add(recordedAnswer(f, strings.TrimSuffix(filepath.Base(file), ".hex")))
	}
	f.Add([]byte("HTTP/1.1 200 OK\r\nLOCATION: http://192.0.2.1/\r\n"))
	f.Add([]byte("<root><device><modelName>a</modelName></device></root>"))
	questions := []question{askDNS(), askMDNS(), askNTP(), askNetBIOS(), askSNMP(), askSSDP()}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			return
		}
		for _, q := range questions {
			s1 := q.read(slices.Clone(b))
			s2 := q.read(slices.Clone(b))
			if e1, e2 := s1.GetSnmpEngine(), s2.GetSnmpEngine(); e1.GetStartedAt() != nil && e2.GetStartedAt() != nil {
				e2.StartedAt = e1.StartedAt // it's counted back from now, and that's another moment for each
			}
			if !proto.Equal(s1, s2) {
				t.Fatal("nondeterministic UDP question read")
			}
			if s1 != nil {
				s1.ObservedAt = timestamppb.New(time.Unix(1, 0))
				contract.Tidy(s1)
				if err := contract.CheckService(s1); err != nil {
					t.Errorf("UDP service failed CheckService: %v", err)
				}
			}
		}
		mongoAnswer(b)
		bsonFields(b)
		mssqlVersion(b)
		upnpDevice(b)
		ntlmChallenge(smb2Body(b, smbSession))
		ntlmChallenge(b)
		canned := func(context.Context, netip.AddrPort) (net.Conn, error) {
			return &cannedAddr{canned{r: bytes.NewReader(b)}}, nil
		}
		for _, ask := range []func(context.Context, *session) *enrichv1.Service{askMongo, askRedis, askMemcached, askMSSQL, askPostgres, askSMB, askRDP, askRTSP, askDNSOverTCP} {
			s := ask(t.Context(), &session{Prober: New(replays{canned}), to: netip.MustParseAddrPort("192.0.2.10:1")})
			if s != nil {
				if s.GetProtocol() == "" && s.GetData() == "" {
					t.Error("a service that nothing is known about")
				}
				s.ObservedAt = timestamppb.New(time.Unix(1, 0))
				contract.Tidy(s)
				if err := contract.CheckService(s); err != nil {
					t.Errorf("TCP service failed CheckService: %v", err)
				}
			}
		}
	})
}

func FuzzUPnPDevice(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceType>urn:schemas-upnp-org:device:MediaRenderer:1</deviceType><friendlyName>Living Room</friendlyName><manufacturer>Example</manufacturer><modelName>One</modelName></device></root>`))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><root><device><modelName>&b;</modelName></device></root>`))
	f.Add([]byte(strings.Repeat("<a>", 100) + strings.Repeat("</x>", 100)))
	f.Add([]byte("<root><device><friendlyName>Bad\x00\x07\xffName</friendlyName></device></root>"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFavicon+1024 {
			return
		}
		u1 := upnpDevice(b)
		u2 := upnpDevice(b)
		if !proto.Equal(u1, u2) {
			t.Fatal("nondeterministic upnpDevice")
		}
		if u1 == nil {
			return
		}
		for _, s := range []string{u1.GetDeviceType(), u1.GetManufacturer(), u1.GetModelName(), u1.GetFriendlyName()} {
			if len(s) > contract.MaxText || !utf8.ValidString(s) || strings.ContainsAny(s, "\x00\r\n\x1b\x7f") {
				t.Fatalf("invalid or oversized UPnP field: %q", s)
			}
		}
		if u1.GetDeviceType()+u1.GetManufacturer()+u1.GetModelName()+u1.GetFriendlyName() == "" {
			t.Fatal("empty Upnp returned")
		}
	})
}

type cannedAddr struct{ canned }

func (*cannedAddr) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 1} }
func (*cannedAddr) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1} }

type replays struct {
	dial func(context.Context, netip.AddrPort) (net.Conn, error)
}

func (r replays) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return r.dial(ctx, to)
}
func (r replays) UDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return r.dial(ctx, to)
}
func (r replays) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	return r.dial(ctx, netip.AddrPort{})
}

// What DNS servers really say about their version. Most of these are from the makers' own images, and
// from Debian, Ubuntu and AlmaLinux, in containers.
func TestDNSServers(t *testing.T) {
	t.Parallel()
	for says, want := range map[string]string{
		"9.18.50":                           "ISC BIND 9.18.50 on \"\": isc:bind:9.18.50",
		"9.11.4-P2":                         "ISC BIND 9.11.4-P2 on \"\": isc:bind:9.11.4-p2",
		"9.11.5-S3":                         "ISC BIND 9.11.5-S3 on \"\": isc:bind:9.11.5-s3",
		"9.11.36-S1-P2":                     "ISC BIND 9.11.36-S1-P2 on \"\": isc:bind:9.11.36-s1-p2",
		"9.17.0a1":                          "ISC BIND 9.17.0a1 on \"\": isc:bind:9.17.0a1",
		"9.20.30-1~deb13u1-Debian":          "ISC BIND 9.20.30 on \"Debian\": isc:bind:9.20.30",
		"9.18.39-0ubuntu0.24.04.9-Ubuntu":   "ISC BIND 9.18.39 on \"Ubuntu\": isc:bind:9.18.39",
		"9.10.3-P4-Ubuntu":                  "ISC BIND 9.10.3-P4 on \"Ubuntu\": isc:bind:9.10.3-p4",
		"9.16.50-RH":                        "ISC BIND 9.16.50 on \"Red Hat Enterprise Linux\": isc:bind:9.16.50",
		"9.11.4-P2-RedHat-9.11.4-26.P2.el7": "ISC BIND 9.11.4-P2 on \"Red Hat Enterprise Linux\": isc:bind:9.11.4-p2",
		"PowerDNS Authoritative Server 4.9.21 (built Dec 14 2026 09:27:25 by root@localhost)": "PowerDNS Authoritative Server 4.9.21 on \"\": powerdns:authoritative:4.9.21",
		"PowerDNS Authoritative Server 4.5.0-alpha1 (built somewhere)":                        "PowerDNS Authoritative Server 4.5.0-alpha1 on \"\": powerdns:authoritative:4.5.0-alpha1",
		"PowerDNS Recursor 5.4.9":                    "PowerDNS Recursor 5.4.9 on \"\": powerdns:recursor:5.4.9",
		"Served by POWERDNS 2.9.22 $Id: something $": "PowerDNS 2.9.22 on \"\": ",
		"unbound 1.26.3":                             "Unbound 1.26.3 on \"\": nlnetlabs:unbound:1.26.3",
		"dnsmasq-pi-hole-v2.90+1":                    "dnsmasq 2.90 on \"\": thekelleys:dnsmasq:2.90",
		"CoreDNS-1.11.1":                             "CoreDNS 1.11.1 on \"\": coredns.io:coredns:1.11.1",
		"Knot DNS 3.4.6":                             "Knot DNS 3.4.6 on \"\": nic:knot_dns:3.4.6",
		"none of your business":                      " on \"\": ",
	} {
		q := askDNS()
		a := new(dns.Msg)
		if err := a.Unpack(q.send); err != nil {
			t.Fatal(err)
		}
		a.Response = true
		a.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: "version.bind.", Rrtype: dns.TypeTXT, Class: dns.ClassCHAOS}, Txt: []string{says}}}
		b, err := a.Pack()
		if err != nil {
			t.Fatal(err)
		}
		s := q.read(b)
		cpes := strings.TrimSuffix(strings.TrimPrefix(strings.Join(s.GetCpes(), " "), "cpe:2.3:a:"), ":*:*:*:*:*:*:*")
		if got := strings.TrimSpace(s.GetProduct()+" "+s.GetVersion()) + fmt.Sprintf(" on %q: %s", s.GetOs(), cpes); got != want {
			t.Errorf("%s: %s, want %s", says, got, want)
		}
	}
}
