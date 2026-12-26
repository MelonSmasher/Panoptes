package probe

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
)

// airplayRecord is a binary property list with nothing in it but txtAirPlay, as it's answered to the qualifier.
func airplayRecord(texts ...string) string {
	var txt bytes.Buffer
	for _, s := range texts {
		txt.WriteByte(byte(len(s))) //nolint:gosec // they're short
		txt.WriteString(s)
	}
	b := []byte("bplist00\xd1\x01\x02ZtxtAirPlay\x4f\x11")
	b = binary.BigEndian.AppendUint16(b, uint16(txt.Len())) //nolint:gosec // see above
	b = append(b, txt.Bytes()...)
	table := len(b)
	b = append(b, 0, 8, 0, 11, 0, 22, 0, 0, 0, 0, 0, 0, 2, 1)
	for _, n := range []uint64{3, 0, uint64(table)} { //nolint:gosec // see above
		b = binary.BigEndian.AppendUint64(b, n)
	}
	return string(b)
}

func vSphere(apiType, version, build string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<soapenv:Body><RetrieveServiceContentResponse xmlns="urn:vim25"><returnval><rootFolder type="Folder">ha-folder-root</rootFolder><propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>
<about><name>VMware ESXi</name><fullName>VMware ESXi ` + version + ` build-` + build + `</fullName><vendor>VMware, Inc.</vendor><version>` + version + `</version><build>` + build + `</build><localeVersion>INTL</localeVersion><localeBuild>000</localeBuild><osType>vmnix-x86</osType><productLineId>embeddedEsx</productLineId><apiType>` + apiType + `</apiType><apiVersion>9.8.7.6</apiVersion></about>
<setting type="OptionManager">HostAgentSettings</setting></returnval></RetrieveServiceContentResponse></soapenv:Body>
</soapenv:Envelope>`
}

// webBy is a page with a header for the software of its server.
func webBy(port uint32, server string, secure bool) *enrichv1.Service {
	s := webOn(port, "", secure)
	s.Data += "\nServer: " + server
	return s
}

var forVersions = []string{"esxi", "winrm", "airplay", "chromecast"}

// Nothing runs the scripts of a page, and ESXi's has its title in one.
func TestTitleByAScript(t *testing.T) {
	t.Parallel()
	for page, want := range map[string]string{
		`<html><head><script>document.write("<title>" + ID_EESX_Welcome + "</title>");</script></head></html>`:                             "VMware ESXi",
		`<html><head><script>document.write("<title>" + ID_VC_Welcome + "</title>");</script></head></html>`:                               "",
		`<html><head><title>Notes</title></head><body>What is ID_EESX_Welcome?</body></html>`:                                              "Notes",
		`<html><head><title>  VMware ESXi </title><script>document.write("<title>" + ID_EESX_Welcome + "</title>")</script></head></html>`: "VMware ESXi",
	} {
		if got, ok := titleOf(page); got != want || ok != (want != "") {
			t.Errorf("%s has the title %q, want %q", page, got, want)
		}
	}
	if s := byGreeting(902, []byte("220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP, MKSDisplayProtocol:VNC , , NFCSSL supported/t\r\n")); s.GetProtocol() != "vmware-auth" {
		t.Errorf("the console service is %q", s.GetProtocol())
	}
	if s := byGreeting(21, []byte("220 ready\r\n")); s.GetProtocol() != "ftp" {
		t.Errorf("a file server is %q", s.GetProtocol())
	}
}

// Each question is one request, which has what the protocol wants, and no name or passphrase of anybody.
func TestQuestionsForVersions(t *testing.T) {
	t.Parallel()
	challenge := func(version ...byte) string {
		return base64.StdEncoding.EncodeToString(windowsChallenge("PC-12", "EXAMPLE", "pc-12.corp.example", "corp.example", [4]byte(version)))
	}
	host := func(title string) []*enrichv1.Service { return []*enrichv1.Service{webOn(443, title, true)} }
	const esxi, http404 = `" + ID_EESX_Welcome + "`, http.StatusNotFound
	const cast = `{"build_info":{"build_type":2,"cast_build_revision":"1.98.765432"},"device_info":{"manufacturer":"%s","model_name":"%s","ssdp_udn":"x"}}`
	const scripted = `<html><head><script src="./en/welcomeRes.js"></script><script>document.write("<title>" + ID_EESX_Welcome + "</title>");</script></head><body></body></html>`
	written := webOn(443, "", true)
	written.Http.Html = scripted
	console := &enrichv1.Service{Port: 902, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "vmware-auth", Data: "220 VMware Authentication Daemon Version 1.10"}
	windows, apple, google := []*enrichv1.Service{webBy(5985, "Microsoft-HTTPAPI/2.0", false)}, []*enrichv1.Service{webBy(7000, "AirTunes/987.65.4", false)}, []*enrichv1.Service{webOn(8008, "", false)}
	for name, tt := range map[string]struct {
		services []*enrichv1.Service
		heard    string
		status   int
		header   []string // of the answer
		answer   string
		want     string
		asked    string
	}{
		"ESXi":                       {host(esxi), "", 200, nil, vSphere("HostAgent", "9.8.7", "12345678"), "443 esxi answered, VMware ESXi     9.8.7-build-12345678", "POST /sdk"},
		"ESXi's title by a script":   {[]*enrichv1.Service{written}, "", 200, nil, vSphere("HostAgent", "9.8.7", "12345678"), "443 esxi answered, VMware ESXi     9.8.7-build-12345678", "POST /sdk"},
		"ESXi by its console":        {append(host("Welcome"), console), "", 200, nil, vSphere("HostAgent", "9.8.7", "12345678"), "443 esxi answered, VMware ESXi     9.8.7-build-12345678", "POST /sdk"},
		"a vCenter":                  {host("VMware ESXi"), "", 200, nil, vSphere("VirtualCenter", "9.8.7", "12345678"), "443 esxi something_else", "POST /sdk"},
		"ESXi without a build":       {host(esxi), "", 200, nil, vSphere("HostAgent", "9.8.7", ""), "443 esxi something_else", "POST /sdk"},
		"ESXi that wants a login":    {host(esxi), "", 401, nil, "", "443 esxi login_wanted", "POST /sdk"},
		"no ESXi":                    {host(esxi), "", 200, nil, "<html></html>", "443 esxi something_else", "POST /sdk"},
		"a page about it":            {host("Notes on VMware ESXi"), "", 200, nil, "", "", ""},
		"Windows":                    {windows, "", 401, []string{"Negotiate " + challenge(10, 0, 0x67, 0x58), "Kerberos"}, "", "5985 winrm answered, Windows     10.0.22631", "POST /wsman"},
		"Windows over TLS":           {[]*enrichv1.Service{webBy(5986, "Microsoft-HTTPAPI/2.0", true)}, "", 401, []string{"Negotiate " + challenge(10, 0, 0x67, 0x58)}, "", "5986 winrm answered, Windows     10.0.22631", "POST /wsman"},
		"Windows with only Kerberos": {windows, "", 401, []string{"Kerberos"}, "", "5985 winrm something_else", "POST /wsman"},
		"Samba's version":            {windows, "", 401, []string{"Negotiate " + challenge(6, 1, 0, 0)}, "", "5985 winrm something_else", "POST /wsman"},
		"no challenge":               {windows, "", 401, []string{"Negotiate !!!", "Negotiate"}, "", "5985 winrm something_else", "POST /wsman"},
		"another web server there":   {[]*enrichv1.Service{webBy(5985, "nginx", false)}, "", 200, nil, "", "", ""},
		"another page of Windows":    {[]*enrichv1.Service{webBy(80, "Microsoft-HTTPAPI/2.0", false)}, "", 200, nil, "", "", ""},
		"an Apple TV":                {apple, "", 200, nil, airplayRecord("acl=0", "features=0x5A7FFFF7,0x1E", "model=AppleTV0,1", "osvers=98.7", "srcvers=987.65.4"), "7000 airplay answered, AirPlay receiver Apple AppleTV0,1   98.7", "GET /info"},
		"a Mac that was heard":       {[]*enrichv1.Service{webOn(7000, "", false)}, "_airplay._tcp", 200, nil, airplayRecord("model=Mac10,1", "osvers=98.7.6"), "7000 airplay answered, AirPlay receiver Apple Mac10,1   98.7.6", "GET /info"},
		"somebody else's speaker":    {apple, "", 200, nil, airplayRecord("manufacturer=Example", "model=EX-1", "osvers=98.7"), "7000 airplay something_else", "GET /info"},
		"no version of a system":     {apple, "", 200, nil, airplayRecord("model=AppleTV0,1", "srcvers=987.65.4"), "7000 airplay something_else", "GET /info"},
		"a record that's too short":  {apple, "", 200, nil, airplayRecord("model=AppleTV0,1") + "\xffosvers=98.7", "7000 airplay something_else", "GET /info"},
		"a Chromecast":               {google, "_googlecast._tcp", 200, nil, fmt.Sprintf(cast, "Google Inc.", "Chromecast Ultra"), "8008 chromecast answered, Chromecast Google Chromecast Ultra  1.98.765432", "GET /setup/eureka_info?params=build_info,device_info"},
		"a television":               {google, "_googlecast._tcp", 200, nil, fmt.Sprintf(cast, "Example", "TV-1"), "8008 chromecast something_else", "GET /setup/eureka_info?params=build_info,device_info"},
		"one with Android":           {google, "_googlecast._tcp", 200, nil, fmt.Sprintf(cast, "Google", "Chromecast with Google TV"), "8008 chromecast something_else", "GET /setup/eureka_info?params=build_info,device_info"},
		"nobody has heard of it":     {google, "", 200, nil, "", "", ""},
		"it's gone":                  {google, "_googlecast._tcp", http404, nil, "", "8008 chromecast something_else", "GET /setup/eureka_info?params=build_info,device_info"},
		"it says nothing":            {apple, "", 0, nil, "", "7000 airplay no_answer", "GET /info"},
		"it says too much":           {host(esxi), "", 200, nil, strings.Repeat("x", about.MaxAnswer+1), "443 esxi no_answer", "POST /sdk"},
		"it has a problem":           {windows, "", 503, nil, "", "5985 winrm no_answer", "POST /wsman"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				asked = append(asked, r.Method+" "+r.URL.String())
				if r.UserAgent() != userAgent {
					t.Errorf("it calls itself %q", r.UserAgent())
				}
				login := r.Header.Get("Authorization")
				switch r.URL.Path {
				case "/wsman":
					token, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(login, "Negotiate "))
					if err != nil || !bytes.Equal(token, ntlmHello) || len(body) > 0 {
						t.Errorf("it sends %q and %q", login, body)
					}
					login = ""
				case "/sdk":
					if !bytes.Contains(body, []byte("<RetrieveServiceContent ")) || r.Header.Get("Content-Type") != "text/xml; charset=utf-8" {
						t.Errorf("it sends %q", body)
					}
				case "/info":
					if !bytes.Equal(body, airplayAsk) || r.Header.Get("Content-Type") != "application/x-apple-binary-plist" {
						t.Errorf("it sends %q", body)
					}
				default:
					if len(body) > 0 {
						t.Errorf("it sends %q", body)
					}
				}
				if login != "" || r.Header.Get("Cookie") != "" {
					t.Errorf("it signs in with %q", login)
				}
				if tt.status == 0 {
					time.Sleep(questionWait + time.Second)
					return
				}
				for _, h := range tt.header {
					w.Header().Add("WWW-Authenticate", h)
				}
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.answer)
			})
			services := make([]*enrichv1.Service, len(tt.services)) // the answers are written into them, and other cases have the same ones
			for i, one := range tt.services {
				services[i] = proto.CloneOf(one)
			}
			at, secure := services[0], services[0].GetSsl() != nil
			start := httptest.NewServer
			if secure {
				start = httptest.NewTLSServer
			}
			server := start(handler)
			h := &house{&loopback{t: t}, map[uint16]netip.AddrPort{uint16(at.GetPort()): portOf(t, server)}} //nolint:gosec // a port
			job := &enrichv1.Job{Questions: forVersions}
			if tt.heard != "" {
				job.Heard = []string{tt.heard}
			}
			q := Questions(h, job)
			if may := q.See(services); may != (tt.asked != "") {
				t.Errorf("there's something to ask: %t", may)
			}
			q.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
			server.Close()
			if got := outcomes(services); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
			if got := strings.Join(asked, ", "); got != tt.asked {
				t.Errorf("it was asked %q, want %q", got, tt.asked)
			}
		})
	}
}

// nowhere remembers where somebody wanted to connect to.
type nowhere struct {
	*loopback
	tried []netip.AddrPort
}

func (n *nowhere) TCP(_ context.Context, to netip.AddrPort) (net.Conn, error) {
	n.tried = append(n.tried, to)
	return nil, errors.New("nobody may connect")
}

// A question only goes to a port that the scan has found open and where something fits. A door controller has none of that, whatever it
// announces, and a machine isn't asked even if something does.
func TestNobodyElseIsAskedForAVersion(t *testing.T) {
	t.Parallel()
	heard := []string{"_airplay._tcp", "_googlecast._tcp"}
	machine := func(port uint32) *enrichv1.Service {
		return &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP}
	}
	for name, services := range map[string][]*enrichv1.Service{
		"nothing is open":                    nil,
		"a door controller":                  {webOn(80, "Door Controller", false), webOn(443, "Door Controller", true), {Port: 4070, Transport: enrichv1.Transport_TRANSPORT_TCP}},
		"another service on the port":        {{Port: 7000, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "ssh"}, {Port: 8008, Transport: enrichv1.Transport_TRANSPORT_UDP, Protocol: "http"}},
		"a controller with a page of ESXi's": {webOn(443, "VMware ESXi", true), machine(502)},
		"a medical device with AirPlay":      {webBy(7000, "AirTunes/987.65.4", false), machine(11112)},
	} {
		n := &nowhere{loopback: &loopback{t: t}}
		q := Questions(n, &enrichv1.Job{Questions: forVersions, Heard: heard})
		if q.See(services) {
			t.Errorf("%s: there's something to ask", name)
		}
		q.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
		if got := outcomes(services); got != "" || len(n.tried) > 0 {
			t.Errorf("%s: %q, after %v", name, got, n.tried)
		}
	}
}

// The length in front of a text decides where it ends, and nothing of it has to be true.
func TestInRecord(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"": "", "osvers=1": "", "\x0bosvers=98.7": "98.7", "x\x0bosvers=98.7more": "98.7", "\x7fosvers=98.7": "", "\x03osvers=98.7": "",
		"\x7fosvers=1\x0bosvers=98.7": "98.7", "\x07osvers=": "", "\x06osvers\x0bosvers=98.7": "98.7",
	} {
		if got := inRecord([]byte(in), "osvers"); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
