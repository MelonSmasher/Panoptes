package probe

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/enrich/profile"
)

// house has a server of the tests at every address and port. It knows what it was asked for.
type house struct {
	*loopback
	at map[uint16]netip.AddrPort
}

func (h *house) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	at, ok := h.at[to.Port()]
	if !ok {
		return nil, fmt.Errorf("there's nothing on port %d", to.Port())
	}
	return h.loopback.TCP(ctx, at)
}

type wanted struct {
	mu   sync.Mutex
	list []string
}

func (w *wanted) of(status int, answer string) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		w.mu.Lock()
		w.list = append(w.list, r.Method+" "+r.URL.String())
		w.mu.Unlock()
		if r.Header.Get("Authorization") != "" || r.ContentLength > 0 {
			rw.WriteHeader(http.StatusTeapot)
			return
		}
		if status == 0 {
			time.Sleep(questionWait + time.Second)
			return
		}
		if status < 0 { // it says that there's more, and hangs up
			rw.Header().Set("Content-Length", fmt.Sprint(len(answer)+100))
			status = -status
		}
		if status == http.StatusFound {
			rw.Header().Set("Location", "/login")
		}
		rw.WriteHeader(status)
		_, _ = fmt.Fprint(rw, answer)
	})
}

func webOn(port uint32, title string, secure bool) *enrichv1.Service {
	s := &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200, Title: &title}}
	if secure {
		s.Ssl = &enrichv1.Ssl{}
	}
	return s
}

func ledTo(s *enrichv1.Service, where string) *enrichv1.Service {
	s.Http.Redirects = []string{where}
	return s
}

const (
	bridge = `{"name":"Hallway","swversion":"1978827000","bridgeid":"00005EFFFE005301","modelid":"BSB002"}`
	hue    = "hue personal wireless lighting"
)

func outcomes(services []*enrichv1.Service) string {
	var list []string
	for _, s := range services {
		for _, a := range s.GetAsked() {
			list = append(list, fmt.Sprintf("%d %s %s", s.GetPort(), a.GetRule(), strings.ToLower(strings.TrimPrefix(a.GetOutcome().String(), "ASKED_OUTCOME_"))))
		}
		for _, a := range s.GetAbout() {
			list = append(list, strings.TrimSpace(strings.Join([]string{a.GetName(), a.GetMaker(), a.GetModel(), a.GetSerialNumber(), a.GetFirmware(), a.GetVersion()}, " ")))
		}
	}
	return strings.Join(list, ", ")
}

func TestQuestionsToADevice(t *testing.T) {
	t.Parallel()
	all := []string{"hue-bridge", "unifi-console", "roku", "sonos", "shelly", "wled"}
	at := netip.MustParseAddr("192.0.2.10")
	for name, tt := range map[string]struct {
		may, heard []string
		services   []*enrichv1.Service
		status     int
		answer     string
		want       string
		asked      string
	}{
		"a Hue Bridge by its page":       {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 200, bridge, "80 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000", "GET /api/0/config"},
		"over TLS, if it has that":       {all, []string{"_hue._tcp"}, []*enrichv1.Service{webOn(80, "x", false), webOn(443, "x", true)}, 200, bridge, "443 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000", "GET /api/0/config"},
		"nothing says that it fits":      {all, nil, []*enrichv1.Service{webOn(80, "Router", false)}, 200, bridge, "", ""},
		"the server doesn't allow it":    {[]string{"roku"}, nil, []*enrichv1.Service{webOn(80, hue, false)}, 200, bridge, "", ""},
		"it's something else":            {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 200, `{"modelid":"X"}`, "80 hue-bridge something_else", "GET /api/0/config"},
		"it isn't there":                 {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 404, "", "80 hue-bridge something_else", "GET /api/0/config"},
		"it leads to a login":            {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 302, "", "80 hue-bridge something_else", "GET /api/0/config"},
		"it wants a login":               {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 401, bridge, "80 hue-bridge login_wanted", "GET /api/0/config"},
		"it's forbidden":                 {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 403, bridge, "80 hue-bridge login_wanted", "GET /api/0/config"},
		"half an answer":                 {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, -200, bridge[:30], "80 hue-bridge no_answer", "GET /api/0/config"},
		"half a page about a login":      {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, -401, "<html>", "80 hue-bridge login_wanted", "GET /api/0/config"},
		"it takes too long":              {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 408, bridge, "80 hue-bridge no_answer", "GET /api/0/config"},
		"it has had enough":              {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 429, bridge, "80 hue-bridge no_answer", "GET /api/0/config"},
		"a name led to the page":         {all, nil, []*enrichv1.Service{ledTo(webOn(80, hue, false), "http://hue.example/")}, 200, bridge, "", ""},
		"a path led to the page":         {all, nil, []*enrichv1.Service{ledTo(webOn(80, hue, false), "/start")}, 200, bridge, "80 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000", "GET /api/0/config"},
		"it has a problem":               {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 503, bridge, "80 hue-bridge no_answer", "GET /api/0/config"},
		"it says nothing":                {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 0, "", "80 hue-bridge no_answer", "GET /api/0/config"},
		"an answer without an end":       {all, nil, []*enrichv1.Service{webOn(80, hue, false)}, 200, strings.Repeat(" ", 200_000) + bridge, "80 hue-bridge something_else", "GET /api/0/config"},
		"after two silences, it's left":  {all, []string{"_hue._tcp", "_shelly._tcp", "_wled._tcp"}, []*enrichv1.Service{webOn(80, "x", false)}, 503, "", "80 hue-bridge no_answer, 80 shelly no_answer", "GET /api/0/config, GET /shelly"},
		"a machine next to it":           {all, nil, []*enrichv1.Service{webOn(80, hue, false), {Port: 502, Transport: enrichv1.Transport_TRANSPORT_TCP}}, 200, bridge, "", ""},
		"a medical device":               {all, nil, []*enrichv1.Service{webOn(80, hue, false), {Port: 11112, Transport: enrichv1.Transport_TRANSPORT_TCP}}, 200, bridge, "", ""},
		"a printer's raw port isn't one": {all, nil, []*enrichv1.Service{webOn(80, hue, false), {Port: 9100, Transport: enrichv1.Transport_TRANSPORT_TCP}}, 200, bridge, "80 hue-bridge answered, Hue Bridge Signify BSB002 00005EFFFE005301 1978827000", "GET /api/0/config"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := &wanted{}
			plain, secure := httptest.NewServer(w.of(tt.status, tt.answer)), httptest.NewTLSServer(w.of(tt.status, tt.answer))
			defer plain.Close()
			defer secure.Close()
			h := &house{&loopback{t: t}, map[uint16]netip.AddrPort{80: portOf(t, plain), 443: portOf(t, secure)}}
			q := Questions(h, &enrichv1.Job{Questions: tt.may, Heard: tt.heard})
			// The device has a second address, and the same is found there. It's asked once.
			second := make([]*enrichv1.Service, len(tt.services))
			for i, s := range tt.services {
				second[i] = proto.CloneOf(s)
			}
			start := time.Now()
			q.See(tt.services)
			q.See(second)
			q.Ask(t.Context(), at, tt.services)
			q.Ask(t.Context(), at.Next(), second)
			if got := outcomes(tt.services); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
			// That nothing came of it only counts where it was asked.
			there := tt.want
			if strings.Contains(there, "something_else") || strings.Contains(there, "no_answer") {
				there = ""
			}
			if got := outcomes(second); got != there {
				t.Errorf("at its second address: %s", got)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			if got := strings.Join(w.list, ", "); got != tt.asked {
				t.Errorf("it was asked %q, want %q", got, tt.asked)
			}
			if took := time.Since(start); took > questionWait+3*time.Second {
				t.Errorf("it took %v", took)
			}
			if n := h.open.Load(); n != 0 {
				t.Errorf("%d connections are still open", n)
			}
		})
	}
	if q := Questions(nil, &enrichv1.Job{Questions: []string{"from-a-newer-server"}, Heard: []string{"_hue._tcp"}}); q != nil {
		t.Error("it asks something that it doesn't know")
	}
	if q := Questions(nil, &enrichv1.Job{Heard: []string{"_hue._tcp"}}); q != nil {
		t.Error("an old server allows nothing, and it asks all the same")
	}
}

// When the job is over, nothing more is sent, and nobody takes that for the device's silence.
func TestQuestionsEndWithTheJob(t *testing.T) {
	t.Parallel()
	w := &wanted{}
	server := httptest.NewServer(w.of(200, bridge))
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	services := []*enrichv1.Service{webOn(80, hue, false)}
	Questions(&house{&loopback{t: t}, map[uint16]netip.AddrPort{80: portOf(t, server)}}, &enrichv1.Job{Questions: []string{"hue-bridge"}}).Ask(ctx, netip.MustParseAddr("192.0.2.10"), services)
	if got := outcomes(services); got != "" || len(w.list) > 0 {
		t.Errorf("got %s, after %v", got, w.list)
	}
}

// A machine is one at all of its addresses, whichever was looked at first.
func TestNoQuestionsToAMachine(t *testing.T) {
	t.Parallel()
	w := &wanted{}
	server := httptest.NewServer(w.of(200, bridge))
	defer server.Close()
	for _, machineFirst := range []bool{true, false} {
		q := Questions(&house{&loopback{t: t}, map[uint16]netip.AddrPort{80: portOf(t, server)}}, &enrichv1.Job{Questions: []string{"hue-bridge"}})
		page, plc := []*enrichv1.Service{webOn(80, hue, false)}, []*enrichv1.Service{{Port: 502, Transport: enrichv1.Transport_TRANSPORT_TCP}}
		if machineFirst {
			q.See(plc)
		}
		if !q.See(page) {
			t.Error("the page is no reason to ask")
		}
		if !machineFirst && q.See(plc) {
			t.Error("there's something to ask a machine")
		}
		q.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), page)
		if got := outcomes(page); got != "" || len(w.list) > 0 {
			t.Errorf("got %s, after %v", got, w.list)
		}
	}
}

// A printer is asked with IPP's one question for reading, by the port alone or by what it announces. The answer is the one
// that CUPS's sample printer has given.
func TestAPrinter(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile("../ipp/testdata/ippeveprinter.hex")
	if err != nil {
		t.Fatal(err)
	}
	answer, err := hex.DecodeString(strings.Join(strings.Fields(string(text)), ""))
	if err != nil {
		t.Fatal(err)
	}
	// The same with a model that nobody can read.
	garbled := bytes.ReplaceAll(bytes.ReplaceAll(answer, []byte("MDL:Laser 7"), []byte("MDL:\x01aser 7")), []byte("Example Laser 7"), []byte("\x01xample Laser 7"))
	refused := []byte{2, 0, 4, 2, 0, 0, 0, 1, 1, 3}
	for name, tt := range map[string]struct {
		status  int
		answer  []byte
		secure  bool
		outcome enrichv1.AskedOutcome
	}{
		"it answers":            {200, answer, false, enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"over TLS":              {200, answer, true, enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"HTTP wants a login":    {401, nil, false, enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"IPP wants a login":     {200, refused, false, enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"it's busy":             {200, []byte{2, 0, 5, 7, 0, 0, 0, 1, 1, 3}, false, enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
		"it sends all it has":   {200, append(bytes.Clone(answer), make([]byte, about.MaxAnswer)...), false, enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
		"its model is garbled":  {200, garbled, false, enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"it's no printer":       {404, []byte("not found"), false, enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"it only has a website": {200, []byte("<html>"), false, enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				// The third and fourth byte are the operation. 0x000b only reads.
				if want := map[bool]string{false: "ipp://192.0.2.10:631/ipp/print", true: "ipps://192.0.2.10:631/ipp/print"}[tt.secure]; !bytes.Contains(b, []byte(want)) {
					t.Errorf("it doesn't ask for %s", want)
				}
				asked = append(asked, fmt.Sprintf("%s %s %s %d %x", r.Method, r.URL, r.Header.Get("Content-Type"), int64(len(b))-r.ContentLength, b[2:4]))
				w.WriteHeader(tt.status)
				_, _ = w.Write(tt.answer)
			})
			server := httptest.NewServer(handler)
			if tt.secure {
				server.Close()
				server = httptest.NewTLSServer(handler)
			}
			defer server.Close()
			services := []*enrichv1.Service{webOn(631, "Laser", tt.secure), webOn(80, "Laser", false)}
			q := Questions(&house{&loopback{t: t}, map[uint16]netip.AddrPort{631: portOf(t, server)}}, &enrichv1.Job{Questions: []string{"ipp-printer"}})
			if !q.See(services) {
				t.Error("there's nothing to ask")
			}
			q.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
			if got := strings.Join(asked, ", "); got != "POST /ipp/print application/ipp 0 000b" {
				t.Errorf("it was asked %s", got)
			}
			s := services[0]
			if len(s.GetAsked()) != 1 || s.GetAsked()[0].GetOutcome() != tt.outcome || len(services[1].GetAsked()) > 0 {
				t.Fatalf("it's %v, want %v", s.GetAsked(), tt.outcome)
			}
			if tt.outcome != enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED {
				if len(s.GetAbout()) > 0 {
					t.Errorf("it says %v", s.GetAbout())
				}
				return
			}
			a := s.GetAbout()[0]
			if err := about.Check(a); err != nil || a.GetMaker() != "Example" || a.GetModel() != "Laser 7" || len(a.GetReadings()) != 2 {
				t.Fatalf("it says %v: %v", a, err)
			}
			if waste := a.GetReadings()[0]; waste.GetKind() != enrichv1.ReadingKind_READING_KIND_WASTE_FULL || waste.GetValue() != 75 {
				t.Errorf("a quarter of the waste tank is free, and it says %v", waste)
			}
		})
	}
}

// A camera is asked with ONVIF's one read-only GetDeviceInformation SOAP call when a camera sign is present:
// mDNS (_onvif._tcp, _rtsp._tcp, _axis-video._tcp), a sibling RTSP port (554/8554/10554), or a camera web page.
// An authentication challenge (HTTP 401/403 or SOAP NotAuthorized/FailedAuthentication on 400/500) records LOGIN_WANTED
// so the camera isn't asked again; no credentials are ever sent.
func TestAnONVIFCamera(t *testing.T) {
	t.Parallel()
	const (
		soap12 = `<?xml version="1.0" encoding="UTF-8"?>` +
			`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">` +
			`<s:Body><tds:GetDeviceInformationResponse>` +
			`<tds:Manufacturer>Example Cam</tds:Manufacturer>` +
			`<tds:Model>Cam-4K</tds:Model>` +
			`<tds:FirmwareVersion>5.7.1</tds:FirmwareVersion>` +
			`<tds:SerialNumber>SN12345</tds:SerialNumber>` +
			`<tds:HardwareId>HW1</tds:HardwareId>` +
			`</tds:GetDeviceInformationResponse></s:Body></s:Envelope>`
		soap11 = `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">` +
			`<soapenv:Body><tds:GetDeviceInformationResponse>` +
			`<Manufacturer>Example Cam</Manufacturer><Model>Cam-4K</Model><FirmwareVersion>5.7.1</FirmwareVersion><SerialNumber>SN12345</SerialNumber>` +
			`</tds:GetDeviceInformationResponse></soapenv:Body></soapenv:Envelope>`
		soapAuthFault = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error">` +
			`<s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized</s:Value></s:Subcode></s:Code>` +
			`<s:Reason><s:Text xml:lang="en">Auth required</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`
		soap11AuthFault = `<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/" xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">` +
			`<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>wsse:FailedAuthentication</faultcode><faultstring>Unauthorized</faultstring></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>`
		soapBusyFault = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">` +
			`<s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>Busy</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`
		soapUnsupported = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:ter="http://www.onvif.org/ver10/error">` +
			`<s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>ter:ActionNotSupported</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`
		soapInvalidSecurity = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">` +
			`<s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>wsse:InvalidSecurity</s:Value></s:Subcode></s:Code></s:Fault></s:Body></s:Envelope>`
		soapSenderFault = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">` +
			`<s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code></s:Fault></s:Body></s:Envelope>`
		soapClientFault = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
			`<soap:Body><soap:Fault><faultcode>soap:Client</faultcode><faultstring>Bad request</faultstring></soap:Fault></soap:Body></soap:Envelope>`
		garbled = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">` +
			`<s:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>&lt;script&gt;</tds:Manufacturer><tds:Model>&lt;b&gt;</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>`
	)
	rtspOn := func(port uint32) *enrichv1.Service {
		return &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "rtsp"}
	}
	camPage := func(port uint32, header, title string, secure bool) *enrichv1.Service {
		s := webOn(port, title, secure)
		if header != "" {
			s.Data = "HTTP/1.1 200 OK\n" + header
		}
		return s
	}

	for name, tt := range map[string]struct {
		heard    []string
		services []*enrichv1.Service
		askPort  uint16 // 0 means must not ask at all
		secure   bool
		status   int
		answer   []byte
		outcome  enrichv1.AskedOutcome
	}{
		"SOAP 1.2 via _onvif._tcp":               {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"SOAP 1.1 via sibling RTSP 554":          {nil, []*enrichv1.Service{webOn(80, "Cam", false), rtspOn(554)}, 80, false, 200, []byte(soap11), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"over TLS via _axis-video._tcp":          {[]string{"_axis-video._tcp"}, []*enrichv1.Service{webOn(443, "AXIS", true)}, 443, true, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"prefers 8000 over 80 with RTSP 554":     {nil, []*enrichv1.Service{webOn(80, "Cam", false), webOn(8000, "Cam", false), rtspOn(554)}, 8000, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"page sign on 80 beats RTSP 554 on 8000": {nil, []*enrichv1.Service{camPage(80, "Server: App-webs/", "Web", false), webOn(8000, "Other", false), rtspOn(554)}, 80, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"read-only port 2020 blocks asking":      {nil, []*enrichv1.Service{webOn(80, "Cam", false), webOn(2020, "Cam", false), rtspOn(554)}, 0, false, 200, []byte(soap12), 0},
		"prefers 8899 over 443":                  {[]string{"_rtsp._tcp"}, []*enrichv1.Service{webOn(443, "Cam", true), webOn(8899, "Cam", false)}, 8899, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"camera web Server header":               {nil, []*enrichv1.Service{camPage(80, "Server: App-webs/", "Web", false)}, 80, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"camera web Title":                       {nil, []*enrichv1.Service{camPage(80, "", "Network Camera", false)}, 80, false, 200, []byte(soap12), enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED},
		"ordinary web server is not asked":       {nil, []*enrichv1.Service{webOn(80, "Welcome", false)}, 0, false, 200, []byte(soap12), 0},
		"AirPlay RTSP 7000 is not asked":         {nil, []*enrichv1.Service{webOn(80, "Welcome", false), rtspOn(7000)}, 0, false, 200, []byte(soap12), 0},
		"machine next to camera blocks asking":   {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false), {Port: 502, Transport: enrichv1.Transport_TRANSPORT_TCP}}, 0, false, 200, []byte(soap12), 0},
		"medical port blocks asking":             {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false), {Port: 11112, Transport: enrichv1.Transport_TRANSPORT_TCP}}, 0, false, 200, []byte(soap12), 0},
		"HTTP 401 wants login":                   {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 401, nil, enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"HTTP 403 wants login":                   {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 403, nil, enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"HTTP 400 SOAP NotAuthorized":            {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 400, []byte(soapAuthFault), enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"HTTP 500 SOAP InvalidSecurity":          {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soapInvalidSecurity), enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"HTTP 500 SOAP 1.1 FailedAuth":           {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soap11AuthFault), enrichv1.AskedOutcome_ASKED_OUTCOME_LOGIN_WANTED},
		"HTTP 500 SOAP Receiver busy":            {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soapBusyFault), enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
		"HTTP 500 plain HTML":                    {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte("<html>500</html>"), enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
		"HTTP 500 ActionNotSupported":            {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soapUnsupported), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 500 SOAP 1.2 Sender":               {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soapSenderFault), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 500 SOAP 1.1 Client":               {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 500, []byte(soapClientFault), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 200 ActionNotSupported":            {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 200, []byte(soapUnsupported), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 200 HTML page":                     {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 200, []byte("<html>not onvif</html>"), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 404 not found":                     {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 404, []byte("not found"), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 200 garbled fields":                {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 200, []byte(garbled), enrichv1.AskedOutcome_ASKED_OUTCOME_SOMETHING_ELSE},
		"HTTP 200 oversized answer":              {[]string{"_onvif._tcp"}, []*enrichv1.Service{webOn(80, "Cam", false)}, 80, false, 200, append([]byte(soap12), bytes.Repeat([]byte(" "), about.MaxAnswer)...), enrichv1.AskedOutcome_ASKED_OUTCOME_NO_ANSWER},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var asked []string
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				if r.Header.Get("Authorization") != "" || bytes.Contains(b, []byte("Security")) || bytes.Contains(b, []byte("Password")) {
					t.Errorf("request carried credentials: header=%q body=%q", r.Header.Get("Authorization"), b)
				}
				if !bytes.Contains(b, []byte("<GetDeviceInformation")) {
					t.Errorf("unexpected SOAP body: %s", b)
				}
				if got := r.Header.Get("Accept"); !strings.Contains(got, "application/soap+xml") {
					t.Errorf("unexpected Accept header: %q", got)
				}
				asked = append(asked, fmt.Sprintf("%s %s %s", r.Method, r.URL, r.Header.Get("Content-Type")))
				w.WriteHeader(tt.status)
				_, _ = w.Write(tt.answer)
			})
			server := httptest.NewServer(handler)
			if tt.secure {
				server.Close()
				server = httptest.NewTLSServer(handler)
			}
			defer server.Close()
			atPorts := map[uint16]netip.AddrPort{}
			for _, s := range tt.services {
				if s.GetProtocol() == "http" {
					atPorts[uint16(s.GetPort())] = portOf(t, server)
				}
			}
			h := &house{&loopback{t: t}, atPorts}
			q := Questions(h, &enrichv1.Job{Questions: []string{"onvif-camera"}, Heard: tt.heard})
			q.See(tt.services)
			q.Ask(t.Context(), netip.MustParseAddr("192.0.2.12"), tt.services)

			if tt.askPort == 0 {
				if len(asked) != 0 || outcomes(tt.services) != "" {
					t.Fatalf("asked=%v outcomes=%q, want silence", asked, outcomes(tt.services))
				}
				return
			}
			if len(asked) != 1 || !strings.HasPrefix(asked[0], "POST /onvif/device_service application/soap+xml;") {
				t.Fatalf("asked=%v, want one SOAP 1.2 POST to /onvif/device_service", asked)
			}
			var target *enrichv1.Service
			for _, s := range tt.services {
				if uint16(s.GetPort()) == tt.askPort {
					target = s
				} else if len(s.GetAsked()) > 0 {
					t.Errorf("port %d was asked too: %v", s.GetPort(), s.GetAsked())
				}
			}
			if target == nil || len(target.GetAsked()) != 1 || target.GetAsked()[0].GetOutcome() != tt.outcome {
				t.Fatalf("port %d asked=%v, want %v", tt.askPort, target.GetAsked(), tt.outcome)
			}
			if tt.outcome != enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED {
				if len(target.GetAbout()) > 0 {
					t.Errorf("unexpected About: %v", target.GetAbout())
				}
				return
			}
			a := target.GetAbout()[0]
			if err := about.Check(a); err != nil || a.GetMaker() != "Example Cam" || a.GetModel() != "Cam-4K" || a.GetFirmware() != "5.7.1" || a.GetSerialNumber() != "SN12345" {
				t.Fatalf("got About=%v err=%v", a, err)
			}
		})
	}
}

// A port that already answered as something else is skipped on the next job; once none is left, nothing is sent.
func TestSkippedPorts(t *testing.T) {
	t.Parallel()
	const soap12 = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">` +
		`<s:Body><tds:GetDeviceInformationResponse><tds:Manufacturer>Example Cam</tds:Manufacturer><tds:Model>Cam-4K</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>`
	var asked int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = w.Write([]byte(soap12))
	}))
	defer server.Close()
	rtsp := &enrichv1.Service{Port: 554, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "rtsp"}
	at := portOf(t, server)
	h := &house{&loopback{t: t}, map[uint16]netip.AddrPort{8000: at, 80: at}}

	// Skip 8000 -> asks 80.
	services := []*enrichv1.Service{webOn(8000, "Other", false), webOn(80, "Cam", false), rtsp}
	j := &enrichv1.Job{
		Questions:    []string{"onvif-camera"},
		SkippedPorts: []*enrichv1.SkippedPorts{{Question: "onvif-camera", Ports: contract.Ports(8000).Ranges()}},
	}
	q := Questions(h, j)
	if !q.See(services) {
		t.Fatal("See returned false with port 80 still unskipped")
	}
	q.Ask(t.Context(), netip.MustParseAddr("192.0.2.12"), services)
	if asked != 1 || len(services[0].GetAsked()) != 0 || len(services[1].GetAsked()) != 1 {
		t.Fatalf("asked=%d p8000=%v p80=%v, want port 80 only", asked, services[0].GetAsked(), services[1].GetAsked())
	}

	// Skip both 8000 and 80 -> nothing left, zero requests.
	asked = 0
	services = []*enrichv1.Service{webOn(8000, "Other", false), webOn(80, "Cam", false), rtsp}
	j.SkippedPorts = []*enrichv1.SkippedPorts{{Question: "onvif-camera", Ports: contract.Ports(80, 8000).Ranges()}}
	q = Questions(h, j)
	if q.See(services) {
		t.Fatal("See returned true with every candidate port skipped")
	}
	q.Ask(t.Context(), netip.MustParseAddr("192.0.2.12"), services)
	if asked != 0 || outcomes(services) != "" {
		t.Fatalf("asked=%d outcomes=%q, want silence", asked, outcomes(services))
	}
}

// slow has no room for a connection for a while.
type slow struct {
	*house
	wait time.Duration
}

func (s *slow) TCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	time.Sleep(s.wait)
	return s.house.TCP(ctx, to)
}

// Waiting for the job's own limits isn't the device's silence.
func TestAQuestionWaitsForItsTurn(t *testing.T) {
	t.Parallel()
	w := &wanted{}
	server := httptest.NewServer(w.of(200, bridge))
	defer server.Close()
	h := &slow{&house{&loopback{t: t}, map[uint16]netip.AddrPort{80: portOf(t, server)}}, questionWait + 500*time.Millisecond}
	services := []*enrichv1.Service{webOn(80, hue, false)}
	Questions(h, &enrichv1.Job{Questions: []string{"hue-bridge"}}).Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
	if got := outcomes(services); !strings.HasPrefix(got, "80 hue-bridge answered") {
		t.Errorf("got %s", got)
	}
}

// busy has no room for a connection until nobody wants it any more.
type busy struct {
	*house
	tried int
}

func (b *busy) TCP(ctx context.Context, _ netip.AddrPort) (net.Conn, error) {
	b.tried++
	<-ctx.Done()
	return nil, ctx.Err()
}

// Without a connection, nothing was asked, and so nobody may say that it was.
func TestNothingWasAsked(t *testing.T) {
	t.Parallel()
	many := &enrichv1.Job{Questions: []string{"hue-bridge", "shelly", "wled"}, Heard: []string{"_hue._tcp", "_shelly._tcp", "_wled._tcp"}}
	synctest.Test(t, func(t *testing.T) {
		b, services, start := &busy{}, []*enrichv1.Service{webOn(80, hue, false)}, time.Now()
		Questions(b, many).Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), services)
		if got := outcomes(services); got != "" || b.tried != 1 || time.Since(start) != questionsWait {
			t.Errorf("a busy worker says %q, after %d attempts and %v", got, b.tried, time.Since(start))
		}
	})
	gone := []*enrichv1.Service{webOn(80, hue, false)}
	Questions(&house{&loopback{t: t}, nil}, many).Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), gone)
	if got := outcomes(gone); got != "" {
		t.Errorf("a port that's closed by now: %s", got)
	}
}

// The usual scan finds out about every port that a question can go to, and none of them is one that's only listened to.
func TestTheUsualScanFindsWhatToAsk(t *testing.T) {
	t.Parallel()
	usual, err := contract.PortsIn(profile.Default().GetTcpPorts())
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range about.Default().Questions() {
		for _, o := range q.When {
			for _, p := range o.Ports {
				if !usual.Has(p) || dial.ReadOnly(p) {
					t.Errorf("%s asks on port %d", q.ID, p)
				}
			}
			if o.Beside != nil {
				for _, p := range o.Beside.Ports {
					if !usual.Has(p) {
						t.Errorf("%s looks beside port %d which the usual scan leaves out", q.ID, p)
					}
				}
			}
		}
	}
	for _, p := range []uint16{102, 104, 502, 1200, 1217, 2404, 2575, 2761, 2762, 4840, 11112, 20000, 44818, 47808} {
		if !usual.Has(p) || !dial.Machine(p) {
			t.Errorf("a machine with port %d could be asked", p)
		}
	}
	for _, p := range dial.Machines() {
		if !usual.Has(p) {
			t.Errorf("the usual scan leaves out port %d of a machine", p)
		}
	}
}

// A requested scan ("Scan now") falls back to the unskipped port list when every candidate port was previously skipped,
// whereas a scheduled scan stays quiet.
func TestONVIFRequestedBypassesSkippedPorts(t *testing.T) {
	t.Parallel()
	const soap12 = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:tds="http://www.onvif.org/ver10/device/wsdl">` +
		`<s:Body><tds:GetDeviceInformationResponse>` +
		`<tds:Manufacturer>Example Cam</tds:Manufacturer><tds:Model>Cam-4K</tds:Model><tds:FirmwareVersion>1.0</tds:FirmwareVersion>` +
		`</tds:GetDeviceInformationResponse></s:Body></s:Envelope>`
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		_, _ = w.Write([]byte(soap12))
	}))
	defer srv.Close()

	rtsp := &enrichv1.Service{Transport: enrichv1.Transport_TRANSPORT_TCP, Port: 554, Protocol: "rtsp"}
	mkServices := func() []*enrichv1.Service {
		return []*enrichv1.Service{webOn(80, "Camera", false), proto.CloneOf(rtsp)}
	}
	skip80 := []*enrichv1.SkippedPorts{{Question: "onvif-camera", Ports: []*enrichv1.PortRange{{First: 80, Last: 80}}}}
	dialer := &house{&loopback{t: t}, map[uint16]netip.AddrPort{80: portOf(t, srv)}}

	sched := Questions(dialer, &enrichv1.Job{
		Reason:       enrichv1.JobReason_JOB_REASON_SCHEDULED,
		Questions:    []string{"onvif-camera"},
		SkippedPorts: skip80,
	})
	svcs := mkServices()
	if sched.See(svcs) {
		t.Fatalf("scheduled scan should skip port 80")
	}
	sched.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), svcs)
	if hits != 0 {
		t.Fatalf("scheduled scan sent %d requests, want 0", hits)
	}

	req := Questions(dialer, &enrichv1.Job{
		Reason:       enrichv1.JobReason_JOB_REASON_REQUESTED,
		Questions:    []string{"onvif-camera"},
		SkippedPorts: skip80,
	})
	svcs = mkServices()
	if !req.See(svcs) {
		t.Fatalf("requested scan ('Scan now') should still see port 80 to ask")
	}
	req.Ask(t.Context(), netip.MustParseAddr("192.0.2.10"), svcs)
	if hits != 1 || len(svcs[0].GetAsked()) != 1 || svcs[0].GetAsked()[0].GetOutcome() != enrichv1.AskedOutcome_ASKED_OUTCOME_ANSWERED {
		t.Fatalf("requested scan hits=%d asked=%v, want 1 ANSWERED", hits, svcs[0].GetAsked())
	}
}
