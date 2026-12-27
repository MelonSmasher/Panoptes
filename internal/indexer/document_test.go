package indexer

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/query"
)

var (
	noon  = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	home  = Ref{"a-1", "main"}
	guest = Ref{"a-2", "guest"}
)

func vlan(n int) *int { return &n }

// everything is a device with something in every field.
func everything() Device {
	return Device{
		// No device has the same twice, but every field has to be there once.
		Facts: []Fact{
			{Fact: "os", Value: "debian"}, {Fact: "os", Value: "windows", Probably: true}, {Fact: "maker", Value: "Example"}, {Fact: "maker", Value: "Another", Probably: true},
			{Fact: "model", Value: "EX-1"}, {Fact: "model", Value: "EX-2", Probably: true}, {Fact: "serial", Value: "X-77"}, {Fact: "asset", Value: "A-1"}, {Fact: "virtual", Value: "vmware", Probably: true},
		},
		State: State{Key: Key{"acme", "dev1"}, Version: 7},
		MACs:  []string{"00:00:5e:00:53:02", "00:00:5e:00:53:01"}, Randomized: true, Vendors: []string{"Example Printers"}, Type: "printer",
		ProbableVendors: []string{"Example Printers", "Example Networks", "Example Networks"}, // one of them is certain
		Site:            &Ref{"s-1", "Office"}, Eyes: []Ref{{"e-2", "eye-south"}, {"e-1", "eye-north"}},
		Tags: []string{"iot", "approved"}, Note: "Spare for the kitchen", Person: `EXAMPLE\sam`, PersonID: "S-1-5-21-1-1-1-7", PersonName: "Sam Rivers", PersonDepartment: "Library", Ownership: "personal", Use: "main", SigninRefused: noon, SigninReasons: []string{"password expired", "wrong password"}, Known: true, Visitor: true,
		FirstSeen: noon.Add(-time.Hour), LastSeen: noon, ArrivedAt: noon.Add(-time.Hour),
		Names: []Name{
			{"printer.home.arpa", "rdns", noon}, {"PRINTER", "netbios", noon}, {"printer.local", "mdns", noon.Add(-time.Minute)},
			{"front-desk.local", "mdns", noon}, {"Printer", "dhcp", noon},
		},
		DHCP: DHCP{VendorClass: "Example Printer 5", Fingerprint: "1,3,6,15"},
		Bindings: []Binding{
			{Space: home, IP: netip.MustParseAddr("2001:db8::5"), Open: true, FirstSeen: noon, LastSeen: noon},
			{Space: home, IP: netip.MustParseAddr("192.0.2.5"), Open: true, Contested: true, FirstSeen: noon, LastSeen: noon},
		},
		Services: []Service{
			{Port: 1900, Transport: "udp", Protocol: "upnp", Source: "passive", Data: "NOTIFY", LastSeen: noon, FirstSeen: noon,
				UPnP: &UPnP{NT: "upnp:rootdevice", USN: "uuid:1::upnp:rootdevice", Server: "MiniUPnPd", Location: "http://192.0.2.5/rootDesc.xml"}},
			{Port: 631, Transport: "tcp", Protocol: "mdns", Source: "passive", Data: "Front Desk _ipp._tcp",
				MDNS: &MDNS{Service: "_ipp._tcp", Name: "Front Desk"}},
			{Port: 137, Transport: "udp", Protocol: "netbios", Source: "passive", Data: "PRINTER WORKGROUP",
				NetBIOS: &NetBIOS{Name: "PRINTER", Workgroup: "WORKGROUP"}},
			found(),
		},
		Locations: []Location{
			{Switch: SwitchPort{"sw-1", "core-1", "0/12"}, Since: noon},
			{Switch: SwitchPort{"sw-1", "core-1", "0/2"}, VLAN: vlan(30), AP: &AccessPoint{"ap-1", "Lobby"}, LLDP: &LLDP{[]string{"phone-20"}, []string{"bridge", "telephone"}}, Port: &PortRuns{100, "half", "Lobby 2.114", 1240}, Since: noon, WiFi: []string{"Guests"}},
		},
		SNMP: SNMP{Name: "core-2", Description: "Example Switch 8", Location: "rack 4", Contact: "helpdesk", StartedAt: noon.AddDate(-2, 0, 0)},
	}
}

// found is a service with something in every field that a worker can fill in.
func found() Service {
	n := proto.Int32(-5)
	service, err := proto.Marshal(&enrichv1.Service{
		Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Product: "nginx", Version: "1.24.0", Os: "Ubuntu", AskedAs: "files.example.com",
		Cpes: []string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}, Data: "HTTP/1.1 200 OK", Access: enrichv1.Access_ACCESS_OPEN,
		Http: &enrichv1.Http{
			Status: 200, Title: proto.String("Log in"), TitleHash: n, Html: "<title>Log in</title>", HtmlHash: n, HeadersHash: n,
			Server: proto.String("nginx/1.24.0"), ServerHash: n, Location: proto.String("https://192.0.2.5/"), Redirects: []string{"/login"},
			Favicon:    &enrichv1.Favicon{Hash: 7, Location: "/favicon.ico"},
			Components: []*enrichv1.HttpComponent{{Name: "PHP", Categories: []string{"Programming languages"}}, {Name: "jQuery", Categories: []string{"JavaScript libraries"}, Version: "3.6.0"}},
		},
		Ssl: &enrichv1.Ssl{
			Cert: &enrichv1.Certificate{
				SubjectCn: "nas.example", Subject: "CN=nas.example", SubjectAltNames: []string{"files.example"}, IssuerCn: "Example Root CA", Issuer: "CN=Example Root CA",
				NotBefore: timestamppb.New(noon.Add(-time.Hour)), NotAfter: timestamppb.New(noon), Sha1: []byte{1, 2}, Sha256: []byte{3, 4}, Serial: "12", Alg: "sha256WithRSAEncryption",
				PubkeyType: "rsa", PubkeyBits: 2048, Extensions: []string{"subjectAltName"}, SelfSigned: true,
			},
			ChainCount: 1, Versions: []string{"tlsv1.2", "tlsv1.3"}, Cipher: &enrichv1.Cipher{Name: "TLS_AES_128_GCM_SHA256", Bits: 128, Version: "tlsv1.3"},
			Alpn: []string{"h2"}, Jarm: proto.String("0"), Ja3S: proto.String("d41d"), OnlyAgreed: true,
		},
		Ssh: &enrichv1.Ssh{Type: "ssh-ed25519", Fingerprint: "SHA256:x", Hassh: "d41d", Ciphers: []string{"aes128-ctr", "3des-cbc"}},
		Smb: &enrichv1.Smb{Versions: []string{"1", "3.0.2"}, Signing: enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL},
		About: []*enrichv1.About{
			{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Rule: "bridge", Name: "Bridge", Maker: "Signify", Model: "BSB002", SerialNumber: "00005EFFFE005301", Firmware: "1978827000", ObservedAt: timestamppb.New(noon), Readings: []*enrichv1.Reading{
				{Kind: enrichv1.ReadingKind_READING_KIND_PAGES_PRINTED, Value: proto.Int64(12408)}, {Kind: enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, Name: "Black toner", Value: proto.Int64(0)},
				{Kind: enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, Name: "Nobody knows"}, {Kind: enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, Name: "Drum", SomeLeft: true}, {Kind: 99, Value: proto.Int64(1)},
			}},
			{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION, Rule: "nextcloud", Name: "Nextcloud", Version: "35.0.4"},
		},
		Upnp:       &enrichv1.Upnp{DeviceType: "MediaRenderer", Manufacturer: "Example Corp", ModelName: "Speaker One", FriendlyName: "Living Room"},
		Screenshot: &enrichv1.Screenshot{UploadId: "shot-1", TakenAt: timestamppb.New(noon), OcrText: "Log in\nPassword", Hash: -5},
	})
	if err != nil {
		panic(err)
	}
	row := activeRow{Service: Service{Port: 443, Transport: "tcp", Source: "active", IP: "192.0.2.5", SpaceID: "a-1", Hash: n, Access: "open", FirstSeen: noon, LastSeen: noon}}
	row.sites, row.real = []string{"files.example.com", "wiki.example.com"}, 2
	row.describe(service, true, true, 2)
	score := func(v float64) *float64 { return &v }
	row.Vulns = []Vulnerability{
		{ID: "CVE-2024-0002", KEV: true, EPSS: score(0.5), CVSS: score(9.8), Severity: "critical", Confidence: "likely"},
		{ID: "CVE-2024-0001", Severity: "unknown", Confidence: "possible", Suppressed: true},
	}
	return row.Service
}

// leaves lists the paths of all values in a JSON document, without positions in lists.
func leaves(t *testing.T, doc Document) map[string]any {
	t.Helper()
	raw, err := doc.encode()
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				walk(strings.TrimPrefix(path+"."+k, "."), x)
			}
		case []any:
			for _, x := range v {
				walk(path, x)
			}
		default:
			out[path] = v
		}
	}
	walk("", v)
	return out
}

// The mapping and the documents come from different places. This holds them together: every
// filter has a value to find, and whatever else is in a document is there on purpose.
func TestDocumentHasEveryField(t *testing.T) {
	t.Parallel()
	doc := everything()
	doc.SupportEnd = "2025-06-30"
	doc.Reading = &single.SearchValues{
		Power: "battery", Runtime: []float64{9}, Toner: []float64{12}, Ink: []float64{5}, Volume: []float64{90},
		Stale: "stale",
	}
	doc.Services = slices.Clone(doc.Services)
	got := leaves(t, Project(doc))

	want := map[string]bool{
		// For display only.
		"device_id": true, "version": true, "known": true, "arrived_at": true, "names.name": true, "names.source": true, "names.last_seen": true,
		"facts.fact": true, "facts.value": true, "facts.probably": true,
		"bindings.contested": true, "bindings.first_seen": true, "bindings.last_seen": true,
		"services.first_seen": true, "services.last_seen": true, "services.ip": true, "services.aspace_id": true, "services.access": true, "services.asked_as": true, "services.other_sites": true, "services.unchecked": true,
		"services.screenshot.id": true, "services.screenshot.taken_at": true,
		"worst_vuln.id": true, "worst_vuln.kev": true, "worst_vuln.severity": true,
		"services.http.server": true, "services.http.location": true, "services.http.redirects": true, "services.http.favicon.location": true,
		"services.ssl.cert.subject.dn": true, "services.ssl.cert.issuer.dn": true, "services.ssl.cert.self_signed": true, "services.ssl.cert.expiring": true,
		"services.ssl.cert.issued": true, "services.ssl.cert.expires": true, "services.ssl.only_agreed": true, "locations.since": true,
		"services.self.reading.kind": true, "services.self.reading.name": true, "services.self.reading.value": true, "services.self.reading.some": true, "services.self.read_at": true,
		// Searched, but not by a filter that has it for itself.
		"locations.port.description": true, "org_id": true, "bindings.state": true, "rule_tags": true, "note": true, "person_name": true,
	}
	for _, f := range query.Default().Fields(Phase + 1) {
		if f.Phase > Phase || !f.IsStored() {
			continue
		}
		switch f.Type {
		case query.Everything:
		case query.Ref:
			want[f.IndexPath()+".id"], want[f.IndexPath()+".name"] = true, true
		default:
			want[f.IndexPath()] = true
			// The device carries the same fields as each service.
			if path, ok := strings.CutPrefix(f.IndexPath(), "services.vulns."); ok {
				want["vulns."+path] = true
			}
		}
	}
	if diff := cmp.Diff(slices.Sorted(maps.Keys(want)), slices.Sorted(maps.Keys(got))); diff != "" {
		t.Errorf("the document's fields aren't the ones that searches look for (-want +got):\n%s", diff)
	}
}

// Whatever a switch or a worker says, no number in a document is larger than the index has room for, and none is left out here.
func TestNumbersFitIntoTheIndex(t *testing.T) {
	t.Parallel()
	doc := everything()
	doc.Locations = []Location{{Switch: SwitchPort{"sw-1", "core-1", "0/2"}, Port: &PortRuns{Speed: math.MaxInt64, Errors: math.MaxInt64}, Since: noon}}
	service, err := proto.Marshal(&enrichv1.Service{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "http", Http: &enrichv1.Http{Status: math.MaxUint32}, Ssl: &enrichv1.Ssl{
		ChainCount: math.MaxUint32, Cipher: &enrichv1.Cipher{Name: "a cipher", Bits: math.MaxUint32}, Cert: &enrichv1.Certificate{SubjectCn: "nas.example", PubkeyType: "rsa", PubkeyBits: math.MaxUint32},
	}})
	if err != nil {
		t.Fatal(err)
	}
	row := activeRow{Service: Service{Port: 443, Transport: "tcp", Source: "active", FirstSeen: noon, LastSeen: noon}}
	row.describe(service, false, false, 0)
	doc.Services = []Service{row.Service}
	got := leaves(t, Project(doc))
	const small = "it can't be any larger where it comes from"
	why := map[string]string{"services.port": small, "locations.vlan": small} // the database only has those there are
	for _, f := range query.Default().Fields(Phase) {
		if path := f.IndexPath(); f.Type == query.Int && f.IsStored() && why[path] == "" && !strings.HasSuffix(path, "hash") { // which are 32 bits anyway
			if got[path] != float64(math.MaxInt32) {
				t.Errorf("%s is %v, with the largest number there is behind it", path, got[path])
			}
		}
	}
	if port := doc.Locations[0].Port; port.Speed != math.MaxInt64 || port.Errors != math.MaxInt64 {
		t.Errorf("the device itself has %+v now", port)
	}
}

func TestProject(t *testing.T) {
	t.Parallel()
	device := everything()
	device.Facts = nil // TestProjectWhatItIs has them
	got, err := json.MarshalIndent(Project(device), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	const want = `{
 "org_id": "acme",
 "device_id": "dev1",
 "version": 7,
 "status": "active",
 "randomized": true,
 "known": true, "visitor": true, "virtual": ["no"], "reverse_proxy": ["no"],
 "has_ipv6": true,
 "has_vuln": true, "worst_vuln": {"id": "CVE-2024-0002", "kev": true, "severity": "critical"},
 "device": {"type": "printer"},
 "mac": ["00:00:5e:00:53:01", "00:00:5e:00:53:02"],
 "vendor": ["Example Printers"], "probable_vendor": ["Example Networks"],
 "hostname": ["Printer", "front-desk.local", "printer.local", "printer.home.arpa"],
 "names": [
  {"name": "Printer", "source": "dhcp", "last_seen": "2026-12-10T12:00:00Z"},
  {"name": "front-desk.local", "source": "mdns", "last_seen": "2026-12-10T12:00:00Z"},
  {"name": "printer.local", "source": "mdns", "last_seen": "2026-12-10T11:59:00Z"},
  {"name": "PRINTER", "source": "netbios", "last_seen": "2026-12-10T12:00:00Z"},
  {"name": "printer.home.arpa", "source": "rdns", "last_seen": "2026-12-10T12:00:00Z"}
 ],
 "site": {"id": "s-1", "name": "Office"},
 "eye": [{"id": "e-1", "name": "eye-north"}, {"id": "e-2", "name": "eye-south"}],
 "tag": ["approved", "iot"],
 "rule_tags": ["cert-expired", "self-signed"],
 "first_seen": "2026-12-10T11:00:00Z",
 "last_seen": "2026-12-10T12:00:00Z",
 "note": "Spare for the kitchen", "person": "EXAMPLE\\sam", "person_id": "S-1-5-21-1-1-1-7", "person_name": "Sam Rivers", "person_department": "Library", "ownership": "personal", "use": "main", "wifi": ["Guests"],
 "signin_refused": "2026-12-10T12:00:00Z", "signin_reason": ["password expired", "wrong password"],
 "arrived_at": "2026-12-10T11:00:00Z",
 "dhcp": {"hostname": "Printer", "vendor_class": "Example Printer 5", "fingerprint": "1,3,6,15"},
 "bindings": [
  {"ip": "192.0.2.5", "aspace": {"id": "a-1", "name": "main"}, "state": "open", "contested": true,
   "first_seen": "2026-12-10T12:00:00Z", "last_seen": "2026-12-10T12:00:00Z"},
  {"ip": "2001:db8::5", "aspace": {"id": "a-1", "name": "main"}, "state": "open",
   "first_seen": "2026-12-10T12:00:00Z", "last_seen": "2026-12-10T12:00:00Z"}
 ],
 "snmp": {"name": "core-2", "description": "Example Switch 8", "location": "rack 4", "contact": "helpdesk", "started_at": "2024-12-10T12:00:00Z"},
 "locations": [
  {"switch": {"id": "sw-1", "name": "core-1", "port": "0/12"}, "since": "2026-12-10T12:00:00Z"},
  {"switch": {"id": "sw-1", "name": "core-1", "port": "0/2"}, "vlan": 30, "ap": {"id": "ap-1", "name": "Lobby"}, "lldp": {"name": ["phone-20"], "capabilities": ["bridge", "telephone"]},
   "port": {"speed": 100, "duplex": "half", "description": "Lobby 2.114", "errors": 1240}, "since": "2026-12-10T12:00:00Z"}
 ],
 "services": [
  {"port": 137, "transport": "udp", "protocol": "netbios", "source": "passive", "data": "PRINTER WORKGROUP",
   "netbios": {"name": "PRINTER", "workgroup": "WORKGROUP"}},
  {"port": 443, "transport": "tcp", "protocol": "http", "source": "active", "ip": "192.0.2.5", "aspace_id": "a-1", "data": "HTTP/1.1 200 OK",
   "product": "nginx", "version": "1.24.0", "cpe": ["cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"], "os": "Ubuntu", "unchecked": false, "hash": -5, "access": "open",
   "app": {"name": "Nextcloud", "version": "35.0.4"},
   "self": {"maker": "Signify", "model": "BSB002", "serial": "00005EFFFE005301", "firmware": "1978827000", "read_at": "2026-12-10T12:00:00Z",
    "reading": [{"kind": "pages_printed", "value": 12408}, {"kind": "supply_left", "name": "Black toner", "value": 0}, {"kind": "supply_left", "name": "Drum", "some": true}]},
   "asked_as": "files.example.com", "other_sites": 1, "http": {"host": ["files.example.com", "wiki.example.com"], "status": 200, "title": "Log in", "title_hash": -5, "html": "<title>Log in</title>", "html_hash": -5, "headers_hash": -5, "server_hash": -5,
    "favicon": {"hash": 7, "location": "/favicon.ico"}, "component": ["PHP", "jQuery"], "component_version": ["jQuery 3.6.0"], "component_category": ["JavaScript libraries", "Programming languages"],
    "server": "nginx/1.24.0", "location": "https://192.0.2.5/", "redirects": ["/login"]},
   "has_ssl": true,
   "ssl": {"text": "CN=nas.example\nCN=Example Root CA\nfiles.example", "chain_count": 1, "version": ["tlsv1.2", "tlsv1.3"], "alpn": ["h2"], "jarm": "0", "ja3s": "d41d", "only_agreed": true,
    "cipher": {"name": "TLS_AES_128_GCM_SHA256", "bits": 128, "version": "tlsv1.3"},
    "cert": {"subject": {"cn": ["nas.example", "files.example"], "dn": "CN=nas.example"}, "issuer": {"cn": "Example Root CA", "dn": "CN=Example Root CA"},
     "expired": true, "fingerprint": ["0102", "0304"], "serial": "12", "alg": "sha256WithRSAEncryption", "pubkey": {"type": "rsa", "bits": 2048},
     "extension": ["subjectAltName"], "self_signed": true, "expiring": false, "issued": "2026-12-10T11:00:00Z", "expires": "2026-12-10T12:00:00Z"}},
   "ssh": {"type": "ssh-ed25519", "fingerprint": "SHA256:x", "shared": true, "hassh": "d41d", "weak": ["3des-cbc"]},
   "smb": {"version": ["1", "3.0.2"], "signing": "optional"},
   "upnp": {"device_type": "MediaRenderer", "manufacturer": "Example Corp", "model_name": "Speaker One", "friendly_name": "Living Room"},
   "has_screenshot": true, "screenshot": {"hash": -5, "label": ["login"], "ocr_text": "Log in\nPassword", "id": "shot-1", "taken_at": "2026-12-10T12:00:00Z"},
   "vulns": [{"id": "CVE-2024-0001", "kev": false, "severity": "unknown", "confidence": "possible", "suppressed": true},
    {"id": "CVE-2024-0002", "kev": true, "epss": 0.5, "cvss": 9.8, "severity": "critical", "confidence": "likely", "suppressed": false}],
   "first_seen": "2026-12-10T12:00:00Z", "last_seen": "2026-12-10T12:00:00Z"},
  {"port": 631, "transport": "tcp", "protocol": "mdns", "source": "passive", "data": "Front Desk _ipp._tcp",
   "mdns": {"service": "_ipp._tcp", "name": "Front Desk"}},
  {"port": 1900, "transport": "udp", "protocol": "upnp", "source": "passive", "data": "NOTIFY",
   "upnp": {"nt": "upnp:rootdevice", "usn": "uuid:1::upnp:rootdevice", "server": "MiniUPnPd", "location": "http://192.0.2.5/rootDesc.xml"},
   "first_seen": "2026-12-10T12:00:00Z", "last_seen": "2026-12-10T12:00:00Z"}
 ],
 "vulns": [{"id": "CVE-2024-0001", "kev": false, "severity": "unknown", "confidence": "possible", "suppressed": true},
  {"id": "CVE-2024-0002", "kev": true, "epss": 0.5, "cvss": 9.8, "severity": "critical", "confidence": "likely", "suppressed": false}]
}`
	var a, b any
	if err := json.Unmarshal([]byte(want), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &b); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(a, b); diff != "" {
		t.Errorf("wrong document (-want +got):\n%s", diff)
	}
}

func TestWhatAWorkerFound(t *testing.T) {
	t.Parallel()
	s := found()
	if s.HasSSL == nil || !*s.HasSSL || !s.SSL.Cert.Expired || !slices.Equal(s.SSL.Cert.Subject.Names, []string{"nas.example", "files.example"}) ||
		!slices.Equal(s.SSL.Cert.Fingerprints, []string{"0102", "0304"}) || !strings.Contains(s.SSL.Text, "Example Root CA") {
		t.Errorf("the TLS details are %+v", s.SSL)
	}
	if !slices.Equal(s.HTTP.Components, []string{"PHP", "jQuery"}) || !slices.Equal(s.HTTP.Categories, []string{"JavaScript libraries", "Programming languages"}) {
		t.Errorf("the components are %v, of %v", s.HTTP.Components, s.HTTP.Categories)
	}

	long, err := proto.Marshal(&enrichv1.Service{Http: &enrichv1.Http{Html: strings.Repeat("é", maxHTML)}})
	if err != nil {
		t.Fatal(err)
	}
	row := activeRow{}
	row.describe(long, false, false, 0)
	if n := len(row.HTTP.HTML); n > maxHTML || n < maxHTML-2 || !utf8.ValidString(row.HTTP.HTML) {
		t.Errorf("a long page has %d bytes in the index", n)
	}
	if row.HasSSL == nil || *row.HasSSL || row.SSL != nil {
		t.Errorf("a service without TLS: %v, %+v", row.HasSSL, row.SSL)
	}
	if row.HasScreenshot == nil || *row.HasScreenshot || row.Screenshot != nil {
		t.Errorf("a service without a screenshot: %v, %+v", row.HasScreenshot, row.Screenshot)
	}
	broken := activeRow{Service: Service{Port: 80, Source: "active"}}
	if broken.describe([]byte{0xff}, false, false, 0); broken.Port != 80 || broken.HTTP != nil {
		t.Errorf("one that can't be read: %+v", broken.Service)
	}
}

// Without a version, nothing is ever found, and that's no good news.
func TestUnchecked(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		names string
		want  string
	}{
		{"", "nobody knows"},
		{"cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", "true"},
		{"cpe:2.3:a:samba:samba:4.19.5:*:*:*:*:*:*:*", "false"},
		{"cpe:2.3:a:eclipse:jetty:*:*:*:*:*:*:*:* cpe:2.3:a:jenkins:jenkins:2.580.3:*:*:*:*:*:*:*", "false"},
	} {
		found, err := proto.Marshal(&enrichv1.Service{Cpes: strings.Fields(tt.names)})
		if err != nil {
			t.Fatal(err)
		}
		row := activeRow{}
		row.describe(found, false, false, 0)
		got := "nobody knows"
		if row.Unchecked != nil {
			got = strconv.FormatBool(*row.Unchecked)
		}
		if got != tt.want {
			t.Errorf("%q can't be checked: %s, want %s", tt.names, got, tt.want)
		}
	}
}

func TestWhatAScreenshotShows(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		html, text string
		login      bool
	}{
		{`<form><input name=p type="password"></form>`, "", true},
		{"<INPUT\n id=p TYPE = 'Password' >", "", true},
		{`<input type=password>`, "", true},
		{`<div id="app"></div>`, "User name\nPassword:\n", true},
		{"", "Enter the PASSCODE", true},
		{`<input type="text" placeholder="passwords"><p type="password">`, "Welcome", false},
		{`<inputs type="password">`, "No passwordless entry", false},
		{"", "", false},
	} {
		s := pictured(&enrichv1.Service{Http: &enrichv1.Http{Html: tt.html}, Screenshot: &enrichv1.Screenshot{OcrText: tt.text}})
		if got := slices.Contains(s.Labels, labelLogin); got != tt.login || len(s.Labels) > 1 {
			t.Errorf("%q with %q has the labels %q", tt.html, tt.text, s.Labels)
		}
	}
	// It's not only for web pages.
	if s := pictured(&enrichv1.Service{Screenshot: &enrichv1.Screenshot{OcrText: "password"}}); s.Labels == nil {
		t.Error("a picture without a page has no label")
	}
}

func TestIsNew(t *testing.T) {
	t.Parallel()
	for ago, want := range map[time.Duration]bool{0: true, 23 * time.Hour: true, 24 * time.Hour: false, 25 * time.Hour: false} {
		if d := (Document{ArrivedAt: noon.Add(-ago)}); d.IsNew(noon) != want {
			t.Errorf("a device that arrived %v ago is new: %v", ago, !want)
		}
	}
	if d := (Document{FirstSeen: noon}); d.IsNew(noon) {
		t.Error("a device that was just there is new")
	}
}

func TestStatus(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		provisional, stale bool
		want               string
	}{
		{false, false, "active"}, {true, false, "provisional"}, {false, true, "stale"}, {true, true, "stale"},
	} {
		if got := Project(Device{Provisional: tt.provisional, Stale: tt.stale}).Status; got != tt.want {
			t.Errorf("provisional %v, stale %v: status %q, want %q", tt.provisional, tt.stale, got, tt.want)
		}
	}
}

func TestBindings(t *testing.T) {
	t.Parallel()
	bind := func(space Ref, ip string, open bool, ago time.Duration) Binding {
		return Binding{Space: space, IP: netip.MustParseAddr(ip), Open: open, LastSeen: noon.Add(-ago)}
	}
	closed := []Binding{
		bind(home, "192.0.2.7", false, 3*time.Hour),
		bind(home, "192.0.2.6", false, 2*time.Hour),
		bind(home, "2001:db8::6", false, time.Hour),
		bind(guest, "198.51.100.6", false, 9*time.Hour),
		bind(guest, "::ffff:198.51.100.9", false, 8*time.Hour), // an IPv4 address all the same
	}
	for _, tt := range []struct {
		name     string
		stale    bool
		bindings []Binding
		want     []string
		ipv6     bool
	}{
		{"none", false, nil, nil, false},
		{"closed ones are left out while the device is active", false, closed, nil, false},
		{"a stale device keeps its last ones", true, closed,
			[]string{"guest 198.51.100.9 last_known", "main 192.0.2.6 last_known", "main 2001:db8::6 last_known"}, true},
		{"open ones come before closed ones", true, append(slices.Clone(closed), bind(home, "192.0.2.9", true, 5*time.Hour)),
			[]string{"guest 198.51.100.9 last_known", "main 192.0.2.9 open", "main 2001:db8::6 last_known"}, true},
		{"every open one counts", false, []Binding{bind(home, "192.0.2.10", true, 0), bind(home, "192.0.2.9", true, 0), bind(guest, "192.0.2.9", true, 0)},
			[]string{"guest 192.0.2.9 open", "main 192.0.2.9 open", "main 192.0.2.10 open"}, false},
	} {
		doc := Project(Device{Stale: tt.stale, Bindings: tt.bindings})
		var got []string
		for _, b := range doc.Bindings {
			got = append(got, b.Space.Name+" "+b.IP+" "+b.State)
		}
		if diff := cmp.Diff(tt.want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tt.name, diff)
		}
		if doc.HasIPv6 != tt.ipv6 {
			t.Errorf("%s: has_ipv6 is %v", tt.name, doc.HasIPv6)
		}
	}
}

// A device can say anything, any number of times.
func TestTooMuch(t *testing.T) {
	t.Parallel()
	d := Device{State: State{Key: Key{"acme", "loud"}, Version: 1}}
	for i := range 10000 {
		seen := noon.Add(time.Duration(i) * time.Second)
		d.Services = append(d.Services, Service{Port: 5353, Protocol: "mdns", MDNS: &MDNS{Name: fmt.Sprint(i)}, LastSeen: seen})
		d.Names = append(d.Names, Name{fmt.Sprint(i), "mdns", seen})
		addr := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 14: byte(i >> 8), 15: byte(i)})
		d.Bindings = append(d.Bindings, Binding{Space: home, IP: addr, Open: true, LastSeen: seen})
		d.Locations = append(d.Locations, Location{Switch: SwitchPort{"sw-1", "core-1", fmt.Sprint(i)}, Since: seen})
	}
	d.Names = append(d.Names, Name{"mine", "user", time.Time{}})
	doc := Project(d)
	if !doc.Truncated {
		t.Error("nothing says that the document is incomplete")
	}
	if n := len(doc.Services); n != maxServices || doc.MissingServices != 10000-maxServices {
		t.Errorf("%d services, and %d are missing", n, doc.MissingServices)
	}
	for _, s := range doc.Services {
		if s.LastSeen.Before(noon.Add((10000 - maxServices) * time.Second)) {
			t.Fatalf("service %s stayed, though newer ones had to go", s.MDNS.Name)
		}
	}
	if n := len(doc.Bindings); n != maxBindings || doc.Bindings[0].LastSeen.Before(noon.Add((10000-maxBindings)*time.Second)) {
		t.Errorf("%d bindings, the first from %v", n, doc.Bindings[0].LastSeen)
	}
	if len(doc.Hostnames) != maxNames || doc.Hostnames[0] != "mine" || doc.Hostnames[1] != "9999" {
		t.Errorf("%d names, starting with %q", len(doc.Hostnames), doc.Hostnames[:2])
	}
	if n := len(doc.Locations); n != maxLocations || doc.Locations[0].Since.Before(noon.Add((10000-maxLocations)*time.Second)) {
		t.Errorf("%d locations, the first since %v", n, doc.Locations[0].Since)
	}
	if doc := Project(everything()); doc.Truncated || doc.MissingServices != 0 {
		t.Error("an ordinary document counts as incomplete")
	}
}

// Project is given what a Source returned, which others may be reading too.
func TestProjectLeavesTheDeviceAlone(t *testing.T) {
	t.Parallel()
	d := everything()
	d.Stale = true
	Project(d)
	want := everything()
	want.Stale = true
	if diff := cmp.Diff(want, d, cmp.Comparer(func(a, b netip.Addr) bool { return a == b })); diff != "" {
		t.Errorf("Project changed the device (-before +after):\n%s", diff)
	}
}

func TestDocumentID(t *testing.T) {
	t.Parallel()
	k := Key{"acme", "01JF0000000000000000000000"}
	if got, ok := parseDocumentID(DocumentID(k)); !ok || got != k {
		t.Errorf("%v comes back as %v, %v", k, got, ok)
	}
	for _, id := range []string{"", "acme", ".dev", "acme."} {
		if k, ok := parseDocumentID(id); ok {
			t.Errorf("%q is read as %v", id, k)
		}
	}
}

// A virtual machine is found as one even if that's only probable: mostly, only its address says so.
func TestProjectVirtualMachines(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		facts []Fact
		want  []string
	}{
		{nil, []string{"no"}},
		{[]Fact{{Fact: "virtual", Value: "no"}}, []string{"no"}},
		{[]Fact{{Fact: "virtual", Value: "other"}}, []string{"yes"}},
		{[]Fact{{Fact: "virtual", Value: "vmware", Probably: true}}, []string{"yes", "vmware"}},
	} {
		if got := Project(Device{OrgID: "acme", DeviceID: "d", Facts: tc.facts}).Virtual; !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.facts, got, tc.want)
		}
	}
}

// What's certain and what's only probable are found by different filters, and a family of systems finds what's in it.
func TestProjectWhatItIs(t *testing.T) {
	t.Parallel()
	got := Project(Device{OrgID: "acme", DeviceID: "d", Facts: []Fact{
		{Fact: "os", Value: "debian", Version: "12"}, {Fact: "maker", Value: "Example", Probably: true}, {Fact: "model", Several: []string{"EX-24", "EX-48"}}, {Fact: "firmware", Value: "1.2"}, {Fact: "serial", Value: "X-77"}, {Fact: "asset", Value: "A-1"},
	}})
	want := Document{OS: []string{"debian", "linux"}, ProbableMaker: []string{"Example"}, Model: []string{"EX-24", "EX-48"}, SerialNumber: "X-77", AssetID: "A-1"}
	same := func(got, want Document) bool {
		return slices.Equal(got.OS, want.OS) && slices.Equal(got.ProbableOS, want.ProbableOS) && slices.Equal(got.Maker, want.Maker) && slices.Equal(got.ProbableMaker, want.ProbableMaker) &&
			slices.Equal(got.Model, want.Model) && slices.Equal(got.ProbableModel, want.ProbableModel) && got.SerialNumber == want.SerialNumber && got.AssetID == want.AssetID
	}
	if !same(got, want) {
		t.Errorf("%v %v %v %v %v %v %v %v", got.OS, got.ProbableOS, got.Maker, got.ProbableMaker, got.Model, got.ProbableModel, got.SerialNumber, got.AssetID)
	}
	two := Project(Device{OrgID: "acme", DeviceID: "d", Facts: []Fact{{Fact: "os", Several: []string{"macos", "windows"}}}})
	if !same(two, Document{ProbableOS: []string{"macos", "apple", "windows"}}) {
		t.Errorf("one that says two things: %v %v", two.OS, two.ProbableOS)
	}
}

// The same goes for one that answers for others. With several programs, each of them finds it.
func TestProjectReverseProxies(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		facts []Fact
		want  []string
	}{
		{nil, []string{"no"}},
		{[]Fact{{Fact: "reverse_proxy", Value: "no"}}, []string{"no"}},
		{[]Fact{{Fact: "reverse_proxy", Value: "other"}}, []string{"yes"}},
		{[]Fact{{Fact: "reverse_proxy", Value: "traefik", Probably: true}}, []string{"yes", "traefik"}},
		{[]Fact{{Fact: "reverse_proxy", Several: []string{"haproxy", "traefik"}}}, []string{"yes", "haproxy", "traefik"}},
	} {
		if got := Project(Device{OrgID: "acme", DeviceID: "d", Facts: tc.facts}).ReverseProxy; !slices.Equal(got, tc.want) {
			t.Errorf("%v: %v, want %v", tc.facts, got, tc.want)
		}
	}
}

func TestThePagesName(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"", "gitlab.example.com"} {
		raw, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: 200}, AskedAs: name})
		if err != nil {
			t.Fatal(err)
		}
		row := activeRow{}
		if row.describe(raw, false, false, 0); row.HTTP == nil || strings.Join(row.HTTP.Host, " ") != name || row.AskedAs != name {
			t.Errorf("as %q: %+v", name, row.HTTP)
		}
		row = activeRow{sites: []string{"a.example.com", "gitlab.example.com"}, real: 2}
		want := []string{"a.example.com", "gitlab.example.com"}
		if name != "" {
			want = []string{"gitlab.example.com", "a.example.com"}
		}
		if row.describe(raw, false, false, 0); row.HTTP == nil || !slices.Equal(row.HTTP.Host, want) || row.OtherSites != map[bool]int{true: 1, false: 2}[name != ""] {
			t.Errorf("as %q, with its sites: %+v", name, row.HTTP)
		}
	}
	raw, err := proto.Marshal(&enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		as    string
		real  int
		want  string
		other int
	}{{"b.example.com", 2, "b.example.com", 1}, {"c.example.com", 2, "", 2}, {"c.example.com", 0, "c.example.com", 0}, {"", 2, "", 2}, {"late.example.com", 2, "late.example.com", 2}} {
		raw, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: 502}, AskedAs: tc.as})
		if err != nil {
			t.Fatal(err)
		}
		row := activeRow{sites: []string{"a.example.com", "b.example.com", "c.example.com"}, real: tc.real} // the last one has no site, and nobody has got to a late one yet
		if row.describe(raw, false, false, 0); row.AskedAs != tc.want || row.OtherSites != tc.other || len(row.HTTP.Host) != 3 && tc.as != "late.example.com" || tc.want != "" && row.HTTP.Host[0] != tc.want {
			t.Errorf("asked as %q with %d sites, it's %q and %d more: %q", tc.as, tc.real, row.AskedAs, row.OtherSites, row.HTTP.Host)
		}
	}
	row := activeRow{sites: []string{"a.example.com"}}
	if row.describe(raw, false, false, 0); row.HTTP == nil || !slices.Equal(row.HTTP.Host, []string{"a.example.com"}) {
		t.Errorf("one that has nothing for its address: %+v", row.HTTP)
	}
}

func TestPassedOnService(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		header string
		passed bool
	}{
		{"Server: nginx", false},
		{"Via: 1.1 Caddy", true},
	} {
		raw, err := proto.Marshal(&enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK\n" + tc.header, Product: "Example",
			About: []*enrichv1.About{{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, SerialNumber: "EX-1"}}})
		if err != nil {
			t.Fatal(err)
		}
		row := activeRow{}
		row.describe(raw, false, false, 0)
		if row.PassedOn != tc.passed || row.Product != "Example" || tc.passed && row.Self != nil || !tc.passed && (row.Self == nil || row.Self.Serial != "EX-1") {
			t.Errorf("%s: %+v", tc.header, row.Service)
		}
	}
}

// The index from before there were several stays in use until the new one is made.
func TestAPageOfTheOldIndex(t *testing.T) {
	t.Parallel()
	for from, want := range map[string]string{
		`{"http": {"host": "gitlab.example.com", "title": "GitLab"}}`: "gitlab.example.com", `{"http": {"host": ["a.example.com", "b.example.com"], "title": "GitLab"}}`: "a.example.com b.example.com",
		`{"http": {"title": "GitLab"}}`: "",
	} {
		var s Service
		if err := json.Unmarshal([]byte(from), &s); err != nil || strings.Join(s.HTTP.Host, " ") != want || s.HTTP.Title != "GitLab" {
			t.Errorf("%s is read as %+v, %v", from, s.HTTP, err)
			continue
		}
		again, err := json.Marshal(s)
		var back Service
		if err != nil || json.Unmarshal(again, &back) != nil || !slices.Equal(back.HTTP.Host, s.HTTP.Host) {
			t.Errorf("%s is written as %s, %v", from, again, err)
		}
	}
	var s Service
	if err := json.Unmarshal([]byte(`{"http": {"host": 7}}`), &s); err == nil {
		t.Error("a number is a name")
	}
}
