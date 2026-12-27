package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

func TestFindMarks(t *testing.T) {
	t.Parallel()
	marks := &hostindex.Highlight{Before: "[[", After: "]]"}
	for _, tt := range []struct {
		name, text string
		copies     []string
		want       string // the marked words, and where they are
	}{
		{"nothing", "SSH-2.0", nil, ""},
		{"one", "SSH-2.0-OpenSSH", []string{"SSH-2.0-[[OpenSSH]]"}, "8-15"},
		{"several", "a b a", []string{"[[a]] b [[a]]"}, "0-1 4-5"},
		{"JavaScript counts some letters twice", "🦀é x", []string{"🦀é [[x]]"}, "4-5"},
		{"the marked word too", "🦀🦀", []string{"[[🦀]]🦀"}, "0-2"},
		{"two parts of a query", "a b c", []string{"[[a]] b c", "a b [[c]]"}, "0-1 4-5"},
		{"that find the same", "a b c", []string{"[[a]] b c", "[[a]] b c"}, "0-1"},
		{"or overlap", "a b c", []string{"[[a b]] c", "a [[b c]]"}, "0-5"},
		{"one that was cut off", "a b", []string{"a [[b"}, ""},
		{"another text", "a b", []string{"a [[c]]"}, ""},
		{"HTML is nothing special", "<em>a</em>", []string{"<em>[[a]]</em>"}, "4-5"},
	} {
		var got []string
		for _, r := range findMarks(tt.text, tt.copies, marks) {
			got = append(got, strings.Join([]string{itoa(r.GetStart()), itoa(r.GetEnd())}, "-"))
		}
		if s := strings.Join(got, " "); s != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, s, tt.want)
		}
	}
}

func itoa(n uint32) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + itoa(n%10)
}

func TestMatchedFirst(t *testing.T) {
	t.Parallel()
	at := func(offsets ...int) map[int]hostindex.Match {
		m := map[int]hostindex.Match{}
		for _, o := range offsets {
			m[o] = hostindex.Match{}
		}
		return m
	}
	for _, tt := range []struct {
		n       int
		matched map[int]hostindex.Match
		want    []int
	}{
		{0, nil, nil},
		{3, nil, []int{0, 1, 2}},
		{9, nil, []int{0, 1, 2, 3}},
		{9, at(7, 5), []int{5, 7, 0, 1}},
		{9, at(1, 2, 3, 4, 5, 6), []int{1, 2, 3, 4}},
	} {
		if diff := cmp.Diff(tt.want, matchedFirst(tt.n, tt.matched, 4)); diff != "" {
			t.Errorf("%d things, %d matched (-want +got):\n%s", tt.n, len(tt.matched), diff)
		}
	}
}

func TestDifferentFirst(t *testing.T) {
	t.Parallel()
	at := func(ip string, port int, title string) indexer.Service {
		return indexer.Service{IP: ip, Port: port, Transport: "tcp", Protocol: "http", HTTP: &indexer.HTTP{Title: title}}
	}
	heard := indexer.Service{Port: 5353, Transport: "udp", Protocol: "mdns", Source: "passive"}
	for name, tt := range map[string]struct {
		services  []indexer.Service
		positions []int
		want      []int
	}{
		"none":                     {nil, nil, nil},
		"the same at each address": {[]indexer.Service{at("a", 80, "x"), at("b", 80, "x"), at("c", 80, "x"), at("a", 443, "y"), at("b", 443, "y")}, []int{0, 1, 2, 3, 4}, []int{0, 3, 1}},
		"another page":             {[]indexer.Service{at("a", 80, "x"), at("b", 80, "y")}, []int{0, 1}, []int{0, 1}},
		"what matched comes first": {[]indexer.Service{at("a", 22, ""), at("a", 80, "x"), at("b", 80, "x")}, []int{1, 2, 0}, []int{1, 0, 2}},
		"what was only announced":  {[]indexer.Service{heard, heard, at("a", 80, "x")}, []int{0, 1, 2}, []int{0, 1, 2}},
	} {
		if diff := cmp.Diff(tt.want, differentFirst(tt.services, tt.positions, 3)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", name, diff)
		}
	}
}

func TestLastPage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		devices uint64
		size    int
		want    uint32
	}{
		{0, 20, 1}, {1, 20, 1}, {20, 20, 1}, {21, 20, 2}, {10000, 20, 500}, {1 << 40, 20, 500}, {50000, 30, 333}, {50000, 100, 100},
	} {
		if got := lastPage(tt.devices, tt.size); got != tt.want {
			t.Errorf("%d devices, %d a page: %d, want %d", tt.devices, tt.size, got, tt.want)
		}
	}
}

func TestServiceDescription(t *testing.T) {
	t.Parallel()
	printer := indexer.Service{Port: 631, Transport: "tcp", Protocol: "mdns", Source: "passive", Data: "x", MDNS: &indexer.MDNS{Service: "_ipp._tcp", Name: "Desk"}}
	got := service(printer)
	want := &apiv1.Service{
		Key: got.GetKey(), Port: 631, Transport: "tcp", Protocol: "mdns", Source: "passive", Data: "x",
		Fields: []*apiv1.FilterValue{{Filter: "mdns.service", Value: "_ipp._tcp"}, {Filter: "mdns.name", Value: "Desk"}},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	keys := map[string]indexer.Service{}
	other, web, media, media2 := printer, printer, printer, printer
	other.MDNS = &indexer.MDNS{Service: "_ipp._tcp", Name: "Hall"}
	web.Port = 80
	media.MDNS, media.UPnP = nil, &indexer.UPnP{USN: "a"}
	media2.MDNS, media2.UPnP = nil, &indexer.UPnP{USN: "b"}
	for _, s := range []indexer.Service{printer, other, web, media, media2} {
		k := serviceKey(s)
		if k == "" || keys[k].Port != 0 {
			t.Errorf("%+v has the key %q, like %+v", s, k, keys[k])
		}
		keys[k] = s
	}
	printer.Data, printer.LastSeen = "y", newClock().now()
	if serviceKey(printer) != got.GetKey() {
		t.Error("the key changes with what the service says")
	}
}

func TestFieldValues(t *testing.T) {
	t.Parallel()
	doc := indexer.Document{
		MACs: []string{"00:00:5e:00:53:01", "00:00:5e:00:53:02"}, Site: &indexer.Ref{ID: "s-1", Name: "Office"}, Randomized: true,
		DHCP: &indexer.DHCP{Fingerprint: "1,3"},
		// These are only for administrators, and whoever calls this doesn't say for whom it is.
		Person: `EXAMPLE\sam`, PersonID: "S-1-5-21-1-1-1-7", PersonName: "Sam Rivers", PersonDepartment: "Library", Ownership: "personal", Use: "main",
	}
	got := map[string][]string{}
	for _, v := range fieldValues(doc, nil, "status", "vendor", "has_vuln") {
		got[v.GetFilter()] = append(got[v.GetFilter()], v.GetValue())
	}
	want := map[string][]string{
		"mac": doc.MACs, "randomized": {"true"}, "has_ipv6": {"false"}, "visitor": {"false"}, "dhcp.fingerprint": {"1,3"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// The hash of a banner can be put into a search the way it's shown, and the same port on two
// addresses is two services.
func TestWhatAWorkerFound(t *testing.T) {
	t.Parallel()
	hash, secure := int32(-1877561255), true
	s := indexer.Service{Port: 443, Transport: "tcp", Protocol: "http", Source: "active", IP: "192.0.2.5", Product: "nginx", Hash: &hash, HasSSL: &secure}
	var got []string
	for _, f := range service(s).GetFields() {
		got = append(got, f.GetFilter()+":"+f.GetValue())
	}
	if want := []string{"product:nginx", "hash:-1877561255", "has_ssl:true"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	other := s
	if other.IP = "192.0.2.6"; serviceKey(other) == serviceKey(s) {
		t.Error("the services on two addresses have one key")
	}
}

// A page has to say if nobody can tell whether a service is vulnerable.
func TestUncheckedServices(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		unchecked *bool
		want      apiv1.UncheckedReason
	}{
		"no version":       {new(true), apiv1.UncheckedReason_UNCHECKED_REASON_NO_VERSION},
		"a version":        {new(false), apiv1.UncheckedReason_UNCHECKED_REASON_UNSPECIFIED},
		"unknown software": {nil, apiv1.UncheckedReason_UNCHECKED_REASON_UNSPECIFIED},
	} {
		got := service(indexer.Service{Port: 445, Transport: "tcp", Source: "active", Product: "Samba", Unchecked: tt.unchecked})
		if got.GetUnchecked() != tt.want {
			t.Errorf("%s: %v, want %v", what, got.GetUnchecked(), tt.want)
		}
		if len(got.GetFields()) != 1 { // the product
			t.Errorf("%s: it has the fields %v", what, got.GetFields())
		}
	}
}

func TestParsed(t *testing.T) {
	t.Parallel()
	s, err := New(Config{WindowDays: 30, argon2: cheap})
	if err != nil {
		t.Fatal(err)
	}
	got := parsed(s.parse(`"🦀 ssh" port:22 -net:192.0.2.0/24 vendor:acme`))
	want := &apiv1.ParsedQuery{
		Normalized: got.GetNormalized(),
		ToNarrow:   `"🦀 ssh" port:22 -(net:192.0.2.0/24) vendor:acme`,
		// The word is what it's called, or what the service on port 22 says.
		Alternatives: []*apiv1.Alternative{{
			Device:  []*apiv1.Term{{Text: `"🦀 ssh"`, Called: true}, {Text: "vendor:acme", Filter: "vendor"}, {Text: "last_seen:<30d", Filter: "last_seen", Implied: true}},
			Present: []*apiv1.QueryObject{{Subject: apiv1.Subject_SUBJECT_SERVICE, Terms: []*apiv1.Term{{Text: "port:22", Filter: "port"}}}},
			Absent:  []*apiv1.QueryObject{{Subject: apiv1.Subject_SUBJECT_BINDING, Terms: []*apiv1.Term{{Text: "net:192.0.2.0/24", Filter: "net"}}}},
		}, {
			Device: []*apiv1.Term{{Text: "vendor:acme", Filter: "vendor"}, {Text: "last_seen:<30d", Filter: "last_seen", Implied: true}},
			Present: []*apiv1.QueryObject{{Subject: apiv1.Subject_SUBJECT_SERVICE, Terms: []*apiv1.Term{
				{Text: `"🦀 ssh"`}, {Text: "port:22", Filter: "port"},
			}}},
			Absent: []*apiv1.QueryObject{{Subject: apiv1.Subject_SUBJECT_BINDING, Terms: []*apiv1.Term{{Text: "net:192.0.2.0/24", Filter: "net"}}}},
		}},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	again := parsed(s.parse(got.GetNormalized()))
	if again.GetNormalized() != got.GetNormalized() {
		t.Errorf("reading it again changes it from %q to %q", got.GetNormalized(), again.GetNormalized())
	}

	// Positions are where a browser finds them.
	bad := parsed(s.parse(`"🦀 ssh" nope:1`))
	if len(bad.GetErrors()) != 1 || len(bad.GetAlternatives()) != 0 || bad.GetNormalized() != "" {
		t.Fatalf("a query with a mistake is %v", bad)
	}
	if r := bad.GetErrors()[0].GetRange(); r.GetStart() != 9 || r.GetEnd() != 13 {
		t.Errorf("the mistake is at %v, want 9 to 13", r)
	}
}

// What a query wants to know about a service's vulnerabilities belongs to that service.
func TestParsedVulnerabilities(t *testing.T) {
	t.Parallel()
	about := func(terms ...*apiv1.Term) []*apiv1.QueryObject {
		return []*apiv1.QueryObject{{Subject: apiv1.Subject_SUBJECT_VULNERABILITY, Terms: append(terms, &apiv1.Term{Text: "vuln.suppressed:false", Filter: "vuln.suppressed", Implied: true})}}
	}
	port := []*apiv1.Term{{Text: "port:443", Filter: "port"}}
	for text, want := range map[string]*apiv1.QueryObject{
		"port:443 vuln.kev:true vuln.severity:critical": {
			Terms: port, Present: about(&apiv1.Term{Text: "vuln.kev:true", Filter: "vuln.kev"}, &apiv1.Term{Text: "vuln.severity:critical", Filter: "vuln.severity"}),
		},
		"port:443 -vuln:CVE-2024-0001": {Terms: port, Absent: about(&apiv1.Term{Text: "vuln:CVE-2024-0001", Filter: "vuln"})},
		"vuln:CVE-2024-0001":           {Present: about(&apiv1.Term{Text: "vuln:CVE-2024-0001", Filter: "vuln"})},
	} {
		want.Subject = apiv1.Subject_SUBJECT_SERVICE
		got := parsed(query.Parse(text, query.Options{Phase: 6}))
		if diff := cmp.Diff([]*apiv1.Alternative{{Present: []*apiv1.QueryObject{want}}}, got.GetAlternatives(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", text, diff)
		}
	}
}

func TestListFilters(t *testing.T) {
	t.Parallel()
	resp, err := searchService{}.ListFilters(calledBy(t, "admin"), nil)
	if err != nil {
		t.Fatal(err)
	}
	others, err := searchService{}.ListFilters(calledBy(t, "viewer"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Each part of the index that's only for administrators has a filter, but for the full name: person: looks in that, too.
	if n, want := len(resp.Msg.GetFilters())-len(others.Msg.GetFilters()), len(indexer.People)-1; n != want {
		t.Errorf("a viewer is offered %d fewer than an administrator, and not %d", n, want)
	}
	filters := map[string]*apiv1.Filter{}
	for _, f := range resp.Msg.GetFilters() {
		filters[f.GetName()] = f
		if f.GetDoc() == "" || f.GetExample() == "" || f.GetSubject() == apiv1.Subject_SUBJECT_UNSPECIFIED {
			t.Errorf("%s isn't described: %v", f.GetName(), f)
		}
	}
	wantCount := 0
	for _, f := range query.Default().Fields(indexer.Phase) {
		if !f.Reading() {
			wantCount++
		} else if filters[f.Name] != nil {
			t.Errorf("offered %s before a reading", f.Name)
		}
	}
	if len(filters) != wantCount {
		t.Errorf("there are %d filters", len(filters))
	}
	want := &apiv1.Filter{Name: "port", Subject: apiv1.Subject_SUBJECT_SERVICE, Type: "int", Comparable: true, Facet: true}
	port := filters["port"]
	want.Doc, want.Example = port.GetDoc(), port.GetExample()
	if diff := cmp.Diff(want, port, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	if filters["net"].GetFacet() || len(filters["status"].GetValues()) != 3 {
		t.Errorf("net: %v, status: %v", filters["net"], filters["status"])
	}
	if kind := filters["device.type"]; !kind.GetFacet() || !slices.Equal(kind.GetValues(), classify.Types()) {
		t.Errorf("device.type: %v", kind)
	}
}

func TestServiceDetails(t *testing.T) {
	t.Parallel()
	issued, expires := newClock().now().Add(-24*time.Hour), newClock().now()
	got := service(indexer.Service{
		Port: 443, Transport: "tcp", Protocol: "http", Source: "active", IP: "192.0.2.5", Access: "open", FirstSeen: issued,
		HTTP: &indexer.HTTP{Status: 301, Title: "Moved", HTML: "<p>long</p>", Server: "nginx", Location: "https://nas.example.com/"},
		App:  &indexer.App{Name: "Nextcloud", Version: "35.0.4"},
		Self: &indexer.Self{Maker: "Signify", Model: "BSB002", Serial: "00005EFFFE005301", Firmware: "1978827000", ReadAt: &issued, Readings: []indexer.Reading{
			{Kind: indexer.SupplyLeft, Name: "Black toner", Value: new(int64(40))}, {Kind: indexer.SupplyLeft, Name: "Drum", Some: true}, {Kind: indexer.WasteFull, Value: new(int64(75))}, {Kind: indexer.PagesPrinted, Value: new(int64(12408))},
		}},
		SSH: &indexer.SSH{Weak: []string{"3des-cbc"}, Shared: new(true), Others: 2}, SMB: &indexer.SMB{Versions: []string{"1"}, Signing: "off"},
		SSL: &indexer.SSL{Text: "every word", OnlyAgreed: true, Cert: &indexer.Certificate{
			Subject: indexer.Subject{Names: []string{"nas.example.com"}, DN: "CN=nas.example.com"}, Issuer: indexer.Issuer{Name: "Example CA", DN: "CN=Example CA"},
			Issued: issued, Expires: expires, SelfSigned: true,
		}},
		HasScreenshot: new(true),
		Screenshot:    &indexer.Screenshot{Hash: -5, Labels: []string{"login"}, Text: "a long text", ID: "shot", TakenAt: issued},
	})
	fields := map[string]string{}
	for _, f := range got.GetFields() {
		if f.GetFilter() == "service.first_seen" {
			t.Error("when it was first seen is there twice")
		}
		fields[f.GetFilter()] = f.GetValue()
		if strings.Contains(f.GetValue(), "long") || strings.Contains(f.GetValue(), "every word") {
			t.Errorf("%s has what's only there to be searched: %q", f.GetFilter(), f.GetValue())
		}
	}
	for filter, want := range map[string]string{"http.status": "301", "http.title": "Moved", "ssl.cert.subject.cn": "nas.example.com", "ssl.cert.issuer.cn": "Example CA",
		"has_screenshot": "", "ssh.weak": "3des-cbc", "ssh.shared": "true", "smb.version": "1", "smb.signing": "off", "app": "Nextcloud", "app.version": "35.0.4",
		"self.maker": "Signify", "self.model": "BSB002", "self.serial": "00005EFFFE005301", "self.firmware": "1978827000"} {
		if fields[filter] != want {
			t.Errorf("%s is %q, want %q", filter, fields[filter], want)
		}
	}
	got.Key, got.Fields = "", nil
	want := &apiv1.Service{
		Port: 443, Transport: "tcp", Protocol: "http", Source: "active", Ip: "192.0.2.5", Access: "open", HttpServer: "nginx", HttpLocation: "https://nas.example.com/",
		FirstSeenAt: timestamppb.New(issued), OtherTlsVersionsUntried: true, SshKeyOthers: 2,
		Certificate: &apiv1.Certificate{IssuedAt: timestamppb.New(issued), ExpiresAt: timestamppb.New(expires), SelfSigned: true, Subject: "CN=nas.example.com", Issuer: "CN=Example CA"},
		Screenshot:  &apiv1.Screenshot{Id: "shot", TakenAt: timestamppb.New(issued), OcrText: "a long text"},
		ReadingsAt:  timestamppb.New(issued), Readings: []*apiv1.Reading{
			{Kind: apiv1.Reading_KIND_SUPPLY_LEFT, Name: "Black toner", Value: new(int64(40))}, {Kind: apiv1.Reading_KIND_SUPPLY_LEFT, Name: "Drum", SomeLeft: true},
			{Kind: apiv1.Reading_KIND_WASTE_FULL, Value: new(int64(75))}, {Kind: apiv1.Reading_KIND_PAGES_PRINTED, Value: new(int64(12408))},
		},
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// The locations that a query asked for come first, so that they're there even if a device has
// many.
func TestLocationsOfAHit(t *testing.T) {
	t.Parallel()
	doc := indexer.Document{}
	for i := range 6 {
		l := indexer.Location{Switch: indexer.SwitchPort{ID: "sw-1", Name: "core-1", Port: "0/1"}}
		if i > 0 {
			l.VLAN = &i
		}
		doc.Locations = append(doc.Locations, l)
	}
	h := hit(doc, []hostindex.Match{{Group: query.Location, Offset: 5}, {Group: query.Binding, Offset: 0}}, nil, time.Now())
	want := &apiv1.Hit{LocationCount: 6}
	for _, vlan := range []uint32{5, 0, 1, 2} {
		l := &apiv1.HitLocation{Switch: &apiv1.Named{Id: "sw-1", Name: "core-1"}, Port: "0/1", Vlan: &vlan, Matched: vlan == 5}
		if vlan == 0 {
			l.Vlan = nil
		}
		want.Locations = append(want.Locations, l)
	}
	if diff := cmp.Diff(want, h, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// Every kind of thing that a filter can be about has a name of its own.
func TestSubjects(t *testing.T) {
	t.Parallel()
	seen := map[apiv1.Subject]string{}
	for _, f := range query.Default().Fields(indexer.Phase + 1) {
		if f.Phase > indexer.Phase {
			continue
		}
		group, s := "", subject(f.Group)
		if f.Group != nil {
			group = f.Group.Path
		}
		if other, ok := seen[s]; s == apiv1.Subject_SUBJECT_UNSPECIFIED || ok && other != group {
			t.Errorf("%s is about %v", f.Name, s)
		}
		seen[s] = group
	}
}

// portsOf writes the ports of a hit like "22/tcp matched 80/tcp".
func portsOf(h *apiv1.Hit) string {
	var out []string
	for _, p := range h.GetOpenPorts() {
		out = append(out, fmt.Sprintf("%d/%s", p.GetPort(), p.GetTransport()))
		for word, is := range map[string]bool{"matched": p.GetMatched(), "exploited": p.GetExploited(), "no_login": p.GetNoLogin(), "expired": p.GetCertificateExpired(), "heard": p.GetHeard()} {
			if is {
				out = append(out, word)
			}
		}
	}
	return strings.Join(out, " ")
}

func TestHitOpenPorts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 4, 3, 2, 1, 0, time.UTC)
	service := func(source string, port int, transport string) indexer.Service {
		return indexer.Service{Source: source, Port: port, Transport: transport}
	}
	open := func(port int) indexer.Service { return service("active", port, "tcp") }
	secure := func(port int, expires time.Time) indexer.Service {
		s := open(port)
		s.SSL = &indexer.SSL{Cert: &indexer.Certificate{Expires: expires}}
		return s
	}
	unlocked := open(6379)
	unlocked.Access = "open"
	locked := open(5432)
	locked.Access = "login"
	other := open(80)
	other.IP = "192.0.2.2"
	var many []indexer.Service
	for port := range 100 {
		many = append(many, open(1000+port))
	}
	crowded := append([]indexer.Service{service("passive", 1, "tcp"), service("passive", 2, "tcp")}, many...)
	bad := slices.Clone(many)
	bad[99].Access = "open"
	hundred := func(from, to int) string {
		var out []string
		for port := from; port < to; port++ {
			out = append(out, fmt.Sprintf("%d/tcp", 1000+port))
		}
		return strings.Join(out, " ")
	}
	for name, tt := range map[string]struct {
		services  []indexer.Service
		matched   []int
		exploited []int
		want      string
		more      uint32
	}{
		"none":                        {},
		"by number, and tcp first":    {services: []indexer.Service{open(443), service("active", 53, "udp"), open(53), open(22)}, want: "22/tcp 53/tcp 53/udp 443/tcp"},
		"two addresses":               {services: []indexer.Service{open(80), other}, matched: []int{1}, want: "80/tcp matched"},
		"open and announced":          {services: []indexer.Service{service("passive", 631, "tcp"), open(631), service("passive", 9100, "tcp")}, want: "631/tcp 9100/tcp heard"},
		"the ears":                    {services: []indexer.Service{service("passive", 5353, "udp"), service("passive", 1900, "udp"), service("passive", 137, "udp"), service("passive", 1900, "tcp")}, want: "1900/tcp heard"},
		"an ear that matched":         {services: []indexer.Service{service("passive", 5353, "udp"), service("passive", 1900, "udp")}, matched: []int{1}, want: "1900/udp matched heard"},
		"an ear that's open":          {services: []indexer.Service{service("passive", 5353, "udp"), service("active", 5353, "udp")}, want: "5353/udp"},
		"no port":                     {services: []indexer.Service{open(0)}},
		"without a login":             {services: []indexer.Service{locked, unlocked}, want: "5432/tcp 6379/tcp no_login"},
		"certificates":                {services: []indexer.Service{secure(443, now.Add(-time.Second)), secure(8443, now.Add(time.Second)), secure(9443, time.Time{})}, want: "443/tcp expired 8443/tcp 9443/tcp"},
		"one of two is exploited":     {services: []indexer.Service{open(80), other, open(81)}, exploited: []int{1}, want: "80/tcp exploited 81/tcp"},
		"too many":                    {services: many, want: hundred(0, 64), more: 36},
		"the last one matched":        {services: many, matched: []int{99}, want: hundred(0, 63) + " 1099/tcp matched", more: 36},
		"the last one needs no login": {services: bad, want: hundred(0, 63) + " 1099/tcp no_login", more: 36},
		"heard ones go first":         {services: crowded, want: hundred(0, 64), more: 36},
		"heard ones aren't counted":   {services: append(slices.Clone(crowded[:2]), many[:64]...), want: hundred(0, 64)},
	} {
		var matches []hostindex.Match
		for _, i := range tt.matched {
			matches = append(matches, hostindex.Match{Group: query.Service, Offset: i}, hostindex.Match{Group: query.Binding, Offset: 0})
		}
		exploited := map[int]bool{}
		for _, i := range tt.exploited {
			exploited[i] = true
		}
		h := &apiv1.Hit{}
		h.OpenPorts, h.MoreOpenPorts = hitOpenPorts(indexer.Document{Services: tt.services}, matches, exploited, now)
		got, want := strings.Fields(portsOf(h)), strings.Fields(tt.want)
		// The words after a port come in any order.
		if !sameWords(got, want) || h.GetMoreOpenPorts() != tt.more {
			t.Errorf("%s: %q and %d more, want %q and %d", name, portsOf(h), h.GetMoreOpenPorts(), tt.want, tt.more)
		}
	}
}

func sameWords(a, b []string) bool {
	ports := func(words []string) []string {
		return slices.DeleteFunc(slices.Clone(words), func(w string) bool { return !strings.Contains(w, "/") })
	}
	sorted := func(words []string) []string { return slices.Sorted(slices.Values(words)) }
	return slices.Equal(ports(a), ports(b)) && slices.Equal(sorted(a), sorted(b))
}

func TestReadingPercentagesInResults(t *testing.T) {
	doc := indexer.Document{Reading: &single.SearchValues{
		Toner: []float64{88, 14.6}, Ink: []float64{12}, Volume: []float64{20, 89.99},
	}}
	got := hit(doc, nil, nil, time.Now()).GetReadingSummary()
	want := []string{"Toner 14% left", "Ink 12% left", "Disk 89% full"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
