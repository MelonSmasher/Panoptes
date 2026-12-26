package about

import (
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

const asking = good + `
questions:
  - id: lamp
    revision: 1
    name: Lamp
    about: device
    when: [{heard: _lamp._tcp, ports: [443, 80]}, {page: {title: '^Lamp$'}, ports: [80]}]
    path: /info
    answer: json
    is: {kind: '^lamp$'}
    maker: Example
    read: {model: about.model, serial: serial}
    source: its own page
    yes: [{answer: '{"kind":"lamp","serial":7,"about":{"model":"L1"}}', maker: Example, model: L1, serial: "7"}]
    no: [{answer: '{"kind":"door"}'}]
`

func TestQuestionsAreRefused(t *testing.T) {
	t.Parallel()
	if _, err := Load(strings.NewReader(asking)); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"a field that nobody knows":      {"path: /info", "path: /info\n    method: POST"},
		"a path with a query":            {"path: /info", "path: /info?reset=1"},
		"a path to somewhere else":       {"path: /info", "path: //192.0.2.1/x"},
		"a path upwards":                 {"path: /info", "path: /a/../b"},
		"another kind of answer":         {"answer: json", "answer: text"},
		"no first sign":                  {"when: [{heard: _lamp._tcp, ports: [443, 80]}, {page: {title: '^Lamp$'}, ports: [80]}]", "when: []"},
		"heard without ports":            {"{heard: _lamp._tcp, ports: [443, 80]}", "{heard: _lamp._tcp}"},
		"something heard that's no kind": {"_lamp._tcp", "_lamp._udp"},
		"ordinary web service":           {"_lamp._tcp", "_http._tcp"},
		"a port alone for a GET":         {"heard: _lamp._tcp", "registered: true"},
		"two first signs in one":         {"{heard: _lamp._tcp, ports: [443, 80]}", "{heard: _lamp._tcp, page: {title: '^Lamp$'}, ports: [80]}"},
		"only a port":                    {"{heard: _lamp._tcp, ports: [443, 80]}", "{ports: [80]}"},
		"a page without ports":           {"{page: {title: '^Lamp$'}, ports: [80]}", "{page: {title: '^Lamp$'}}"},
		"a page like many others":        {"{title: '^Lamp$'}", "{title: '^Login$'}"},
		"nothing that has to be there":   {"is: {kind: '^lamp$'}", "is: {}"},
		"a value without a pattern":      {"is: {kind: '^lamp$'}", "is: {kind: }"},
		"a place that isn't one":         {"about.model", "about..model"},
		"a version of a device":          {"serial: serial}", "serial: serial, version: v}"},
		"a model of an application":      {"about: device", "about: application"},
		"two makers":                     {"serial: serial}", "serial: serial, maker: m}"},
		"an example that's wrong":        {"model: L1,", "model: L2,"},
		"a counterexample that's right":  {`{"kind":"door"}`, `{"kind":"lamp"}`},
		"the ID of a rule":               {"id: lamp", "id: lab"},
		"what nothing else can tell":     {"about: device", "about: device\n    tells: model"},
		"no source":                      {"source: its own page\n", "source: ''\n"},
	} {
		text := strings.Replace(asking, change[0], change[1], 1)
		if text == asking {
			t.Fatalf("%s: nothing has changed", name)
		}
		if _, err := Load(strings.NewReader(text)); err == nil {
			t.Errorf("%s: it's taken", name)
		}
	}
}

// A question goes to one port, and to the same one each time, whatever order the ports were found in.
func TestWhereAQuestionGoes(t *testing.T) {
	t.Parallel()
	s, err := Load(strings.NewReader(asking))
	if err != nil {
		t.Fatal(err)
	}
	q := s.Questions()[0]
	port := func(n uint16, title string) Port { return Port{Number: n, Page: &Page{Title: title}} }
	for name, tt := range map[string]struct {
		heard []string
		ports []Port
		want  uint16
	}{
		"nothing fits":                    {nil, []Port{port(80, "Hello"), port(443, "Hello")}, 0},
		"heard, and both ports are there": {[]string{"_lamp._tcp"}, []Port{port(80, "x"), port(443, "x")}, 443},
		"another protocol":                {[]string{"_lamp._tcp"}, []Port{{Number: 80, Protocol: "ssh"}}, 0},
		"heard, and only one":             {[]string{"_http._tcp", "_lamp._tcp"}, []Port{port(8080, "x"), port(80, "x")}, 80},
		"heard, and neither":              {[]string{"_lamp._tcp"}, []Port{port(8080, "x")}, 0},
		"a page that a name led to":       {nil, []Port{{Number: 80, Page: &Page{Title: "Lamp"}, ByName: true}}, 0},
		"heard, whatever its page is":     {[]string{"_lamp._tcp"}, []Port{{Number: 80, Page: &Page{}, ByName: true}}, 80},
		"a page":                          {nil, []Port{port(8080, "Lamp"), port(80, "Lamp")}, 80},
	} {
		for range 2 {
			got := uint16(0)
			if i := q.Where(tt.heard, tt.ports); i >= 0 {
				got = tt.ports[i].Number
			}
			if got != tt.want {
				t.Errorf("%s: port %d, want %d", name, got, tt.want)
			}
			slices.Reverse(tt.ports)
		}
	}
}

// A server's controller is only asked what its own first page fits, and one that has no such page isn't asked at all.
func TestWhichControllersAreAsked(t *testing.T) {
	t.Parallel()
	s, err := Load(strings.NewReader(string(rules)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ title, server, html, want string }{
		{"iDRAC9 - Login", "", "", ""}, {"", "", `<script>top.location.href="/restgui/start.html"</script>`, ""},
		{"iLO 5", "HPE-iLO-Server/1.30", "", "hpe-ilo"}, {"HPE iLO 6", "", "", "hpe-ilo"}, {"", "HPE-iLO-Server/2.31", "", "hpe-ilo"},
		{"iLO 4", "HP-iLO-Server/2.50", "", "hp-ilo-4"}, {"HP iLO 4", "", "", "hp-ilo-4"},
		{"iLO 3", "HP-iLO-Server/1.30", "", ""}, {"HP Integrated Lights-Out 2", "HP-iLO-Server/1.30", "", ""},
		{"How we installed iLO 5", "nginx", "", ""}, {"Silo 5", "", "", ""},
	} {
		h := http.Header{}
		if tt.server != "" {
			h.Set("Server", tt.server)
		}
		for port, want := range map[uint16]string{443: tt.want, 8443: "", 80: ""} {
			var got []string
			for _, q := range s.Questions() {
				if q.Where(nil, []Port{{Number: port, Page: &Page{Title: tt.title, HTML: tt.html, Header: h}}}) >= 0 {
					got = append(got, q.ID)
				}
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%q, %q on %d: asked %v, want %q", tt.title, tt.server, port, got, want)
			}
		}
	}
}

func TestReadingAnswers(t *testing.T) {
	t.Parallel()
	places := []string{"a", "a.b", "a.b.c", "n", "yes", "list", "list.0", "list.1.c", "list.-1", "a.0"}
	for _, tt := range []struct{ text, want string }{
		{`{"a":{"b":{"c":"x"}},"n":1.50,"yes":true,"list":["x"],"z":"secret"}`, "a.b.c=x list.0=x n=1.50 yes=true"},
		{`{"list":[{"c":"x"},{"c":"y"}]}`, "list.1.c=y"}, {`{"list":[]}`, ""}, {`{"list":{"0":"x"}}`, "list.0=x"},
		{`{"a":"x","a.b":"y"}`, "a=x"},
		{`["a"]`, ""}, {`{"a":`, ""}, {"", ""}, {strings.Repeat(`{"a":`, 20_000), ""},
	} {
		if got := joined(fromJSON([]byte(tt.text), places)); got != tt.want {
			t.Errorf("%.40s: %q, want %q", tt.text, got, tt.want)
		}
	}
	for _, tt := range []struct{ text, want string }{
		{`<a xmlns="x"><b><c>one</c><c>two</c></b><b><c>three</c></b></a>`, "a.b.c=one a.b= a="},
		{`<a><b><c>x &amp; y<![CDATA[ <z>]]></c></b></a>`, "a.b.c=x & y <z> a.b= a="},
		{`<!DOCTYPE a [<!ENTITY e SYSTEM "file:///etc/passwd">]><a>&e;</a>`, ""},
		{`<a.b>one</a.b>`, ""}, {`<z><a>one</a></z><a>two</a>`, "a=two"}, {`<a>1<z>2<b>3</b></z>4</a>`, "a=14"},
		{`<a><b>half`, ""}, {strings.Repeat("<a>", 5000), ""}, {"", ""},
	} {
		if got := joined(fromXML([]byte(tt.text), places)); got != tt.want {
			t.Errorf("%.40s: %q, want %q", tt.text, got, tt.want)
		}
	}
}

// No answer makes a worker take much more room than it has itself. It isn't parallel, so that it only counts its own.
func TestAnswersTakeLittleRoom(t *testing.T) {
	long, list := strings.Repeat("A", MaxAnswer/2), &strings.Builder{}
	for i := 0; list.Len() < MaxAnswer/2-20; i++ {
		fmt.Fprintf(list, "<b%d/>", i)
	}
	wide := strings.Repeat(`{"a":[]},`, MaxAnswer/9-10)
	for name, read := range map[string]func() map[string]string{
		"a long name around many short ones": func() map[string]string {
			return fromXML([]byte("<"+long+">"+list.String()+"</"+long+">"), []string{"a.b"})
		},
		"many inside one that's wanted": func() map[string]string {
			return fromXML([]byte("<a>"+list.String()+list.String()+"</a>"), []string{"a.b"})
		},
		"many of one that's wanted": func() map[string]string {
			return fromXML([]byte("<a>"+strings.Repeat("<b>x</b>", MaxAnswer/8-2)+"</a>"), []string{"a.b"})
		},
		"a list": func() map[string]string { return fromJSON([]byte(`{"l":[`+wide+`1]}`), []string{"l.a"}) },
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		read()
		runtime.ReadMemStats(&after)
		if took := after.TotalAlloc - before.TotalAlloc; took > 8<<20 {
			t.Errorf("%s: %d KB took %d KB", name, MaxAnswer>>10, took>>10)
		}
	}
}

func joined(m map[string]string) string {
	var list []string
	for k, v := range m {
		list = append(list, k+"="+v)
	}
	slices.Sort(list)
	return strings.Join(list, " ")
}

// What a device says is shown to people, so it has to look like what it's meant to be.
func TestHostileValues(t *testing.T) {
	t.Parallel()
	s, err := Load(strings.NewReader(asking))
	if err != nil {
		t.Fatal(err)
	}
	q := s.Questions()[0]
	for model, want := range map[string]string{"L 1": "L 1", " L\\n1 ": "L 1", "<b>L1</b>": "", "L\\u202e1": "", strings.Repeat("L", 101): "", "Größe 1": "Größe 1", "": ""} {
		if a := q.Understand([]byte(`{"kind":"lamp","about":{"model":"` + model + `"}}`)); a.GetModel() != want {
			t.Errorf("%q becomes %q, want %q", model, a.GetModel(), want)
		}
	}
	if a := q.Understand([]byte(`{"kind":"lamp","serial":"` + strings.Repeat("7", MaxAnswer) + `"}`)); a != nil {
		t.Errorf("an answer that's too long says %v", a)
	}
}

func TestThePageOfAService(t *testing.T) {
	t.Parallel()
	title, hash := "Hi", int32(7)
	p := PageOf(&enrichv1.Service{Data: "HTTP/1.1 200 OK\nServer: Roku/9.4.0 UPnP/1.0\nX: y", Http: &enrichv1.Http{Title: &title, Html: "<p>", Favicon: &enrichv1.Favicon{Hash: hash}}})
	if p.Title != "Hi" || p.HTML != "<p>" || *p.Icon != 7 || p.Header.Get("Server") != "Roku/9.4.0 UPnP/1.0" || len(p.Header) != 2 {
		t.Errorf("got %+v", p)
	}
	if p := PageOf(&enrichv1.Service{}); p.Icon != nil || len(p.Header) != 0 {
		t.Errorf("got %+v", p)
	}
}

func FuzzAnswer(f *testing.F) {
	f.Add([]byte(`{"modelid":"BSB002","bridgeid":"00005EFFFE005301"}`))
	f.Add([]byte(`<root><device><manufacturer>Sonos</manufacturer></device></root>`))
	f.Add([]byte(strings.Repeat("<a>", 150) + strings.Repeat("</a>", 150)))
	f.Add([]byte(`<!DOCTYPE x [<!ENTITY a "aaaaaaaaaa">]><root><device><manufacturer>&a;</manufacturer></device></root>`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxAnswer+1024 {
			return
		}
		for _, q := range Default().Questions() {
			a1 := q.Understand(b)
			a2 := q.Understand(b)
			if (a1 == nil) != (a2 == nil) {
				t.Fatalf("nondeterministic Understand for %s", q.ID)
			}
			if a1 != nil {
				if a1.GetMaker() != a2.GetMaker() || a1.GetModel() != a2.GetModel() || a1.GetFirmware() != a2.GetFirmware() || a1.GetSerialNumber() != a2.GetSerialNumber() || a1.GetVersion() != a2.GetVersion() {
					t.Fatalf("nondeterministic Understand result for %s", q.ID)
				}
				for _, v := range []string{a1.GetMaker(), a1.GetModel(), a1.GetSerialNumber(), a1.GetFirmware()} {
					if v != "" && !plain.MatchString(v) {
						t.Errorf("%q", v)
					}
				}
				a1.ObservedAt = timestamppb.New(time.Unix(1, 0))
				if err := Check(a1); err != nil {
					t.Errorf("%s failed Check: %v", q.ID, err)
				}
			}
		}
	})
}

func TestReadings(t *testing.T) {
	t.Parallel()
	const left, full, pages = enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, enrichv1.ReadingKind_READING_KIND_WASTE_FULL, enrichv1.ReadingKind_READING_KIND_PAGES_PRINTED
	n := func(n int64) *int64 { return &n }
	for name, tt := range map[string]struct {
		r  *enrichv1.Reading
		ok bool
	}{
		"toner":                   {&enrichv1.Reading{Kind: left, Name: "Black (CF410X)® #1", Value: n(75)}, true},
		"empty":                   {&enrichv1.Reading{Kind: left, Value: n(0)}, true},
		"nobody knows":            {&enrichv1.Reading{Kind: left, Name: "Drum"}, true},
		"some is left":            {&enrichv1.Reading{Kind: left, Name: "Drum", SomeLeft: true}, true},
		"many pages":              {&enrichv1.Reading{Kind: pages, Value: n(1_234_567)}, true},
		"unknown as minus two":    {&enrichv1.Reading{Kind: left, Value: n(-2)}, false},
		"more than there can be":  {&enrichv1.Reading{Kind: full, Value: n(101)}, false},
		"some, and how much":      {&enrichv1.Reading{Kind: left, Value: n(7), SomeLeft: true}, false},
		"some waste":              {&enrichv1.Reading{Kind: full, SomeLeft: true}, false},
		"no kind":                 {&enrichv1.Reading{Value: n(7)}, false},
		"text that turns around":  {&enrichv1.Reading{Kind: left, Name: "a\u202eb"}, false},
		"a kind from years ahead": {&enrichv1.Reading{Kind: 99}, false},
	} {
		a := &enrichv1.About{Subject: enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE, Rule: "printer", Revision: 1, Name: "X", ObservedAt: timestamppb.Now(), Readings: []*enrichv1.Reading{tt.r}}
		if err := Check(a); (err == nil) != tt.ok {
			t.Errorf("%s: %v", name, err)
		}
		if a.Subject = enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION; Check(a) == nil {
			t.Errorf("%s: an application has it", name)
		}
	}
}

// A question in code has nothing that a rule could get wrong, and only goes by a port that's registered for it.
func TestQuestionsInCode(t *testing.T) {
	t.Parallel()
	const good = `{format: 2, questions: [{id: printer, revision: 1, name: P, about: device, source: x, code: ipp, when: [{registered: true, ports: [631]}]}]}`
	if _, err := Load(strings.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string][2]string{
		"another protocol": {"code: ipp", "code: ftp"}, "another port": {"631", "80"}, "a path": {"source: x", "source: x, path: /x"},
		"an application": {"about: device", "about: application"}, "no sign": {"registered: true, ", ""}, "two signs": {"registered: true", "registered: true, heard: _ipp._tcp"},
		"onvif by port alone": {"code: ipp", "code: onvif"},
	} {
		if _, err := Load(strings.NewReader(strings.Replace(good, change[0], change[1], 1))); err == nil {
			t.Errorf("%s: it's taken", what)
		}
	}
}

// A camera question can go by a sibling RTSP port, and never asks on the RTSP port itself or on AirPlay's port 7000.
func TestBesideSign(t *testing.T) {
	t.Parallel()
	const good = `{format: 2, questions: [{id: cam, revision: 1, name: Cam, about: device, source: x, code: onvif, when: [{beside: {protocol: rtsp, ports: [554, 8554, 10554]}, ports: [8899, 8000, 443, 80]}]}]}`
	s, err := Load(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string][2]string{
		"another protocol": {"protocol: rtsp", "protocol: http"},
		"AirPlay port":     {"554, 8554, 10554", "7000"},
		"no sibling ports": {"ports: [554, 8554, 10554]", "ports: []"},
		"two signs":        {"beside: {protocol: rtsp, ports: [554, 8554, 10554]}", "heard: _rtsp._tcp, beside: {protocol: rtsp, ports: [554]}"},
	} {
		if _, err := Load(strings.NewReader(strings.Replace(good, change[0], change[1], 1))); err == nil {
			t.Errorf("%s: it's taken", what)
		}
	}
	q := s.Questions()[0]
	httpOn := func(n uint16) Port { return Port{Number: n, Protocol: "http", Page: &Page{}} }
	rtspOn := func(n uint16) Port { return Port{Number: n, Protocol: "rtsp"} }
	for name, tt := range map[string]struct {
		ports []Port
		want  uint16
	}{
		"RTSP 554 beside HTTP 80 and 8000 picks 8000": {[]Port{httpOn(80), rtspOn(554), httpOn(8000)}, 8000},
		"RTSP 8554 beside HTTP 80 picks 80":           {[]Port{httpOn(80), rtspOn(8554)}, 80},
		"RTSP 554 beside 8899 and 443 picks 8899":     {[]Port{httpOn(443), httpOn(8899), rtspOn(554)}, 8899},
		"RTSP 7000 (AirPlay) is ignored":              {[]Port{httpOn(80), rtspOn(7000)}, 0},
		"RTSP 554 alone has no HTTP port to ask":      {[]Port{rtspOn(554)}, 0},
		"HTTP 80 alone has no RTSP sign":              {[]Port{httpOn(80)}, 0},
		"wrong protocol on 554 is ignored":            {[]Port{httpOn(80), {Number: 554, Protocol: "ssh"}}, 0},
	} {
		for range 2 {
			got := uint16(0)
			if i := q.Where(nil, tt.ports); i >= 0 {
				got = tt.ports[i].Number
			}
			if got != tt.want {
				t.Errorf("%s: port %d, want %d", name, got, tt.want)
			}
			slices.Reverse(tt.ports)
		}
	}
}

func TestONVIFPageBeforeRTSPAndSkip(t *testing.T) {
	t.Parallel()
	var onvifQ *Question
	for _, q := range Default().Questions() {
		if q.ID == "onvif-camera" {
			q := q
			onvifQ = &q
			break
		}
	}
	if onvifQ == nil {
		t.Fatal("onvif-camera question missing")
	}
	ports := []Port{
		{Number: 8000, Protocol: "http", Page: &Page{Title: "Dashboard"}},
		{Number: 80, Protocol: "http", Page: &Page{Header: http.Header{"Server": {"App-webs/"}}}},
		{Number: 554, Protocol: "rtsp"},
	}
	if i := onvifQ.Where(nil, ports); i < 0 || ports[i].Number != 80 {
		t.Fatalf("first candidate: idx=%d, want port 80 (camera page before RTSP beside)", i)
	}
	if i := onvifQ.Where(nil, ports, 80); i < 0 || ports[i].Number != 8000 {
		t.Fatalf("after skipping 80: idx=%d, want port 8000", i)
	}
	if i := onvifQ.Where(nil, ports, 80, 8000); i >= 0 {
		t.Fatalf("after skipping all: idx=%d (port %d), want -1", i, ports[i].Number)
	}
}

func TestPageLimits(t *testing.T) {
	t.Parallel()
	p := &Page{HTML: strings.Repeat("x", maxHTML+1)}
	p.prepare()
	if len(p.HTML) != maxHTML {
		t.Errorf("kept %d bytes of HTML, want %d", len(p.HTML), maxHTML)
	}
}

func TestQuestionLimits(t *testing.T) {
	t.Parallel()
	var list []string
	for i := range MaxQuestions + 1 {
		list = append(list, fmt.Sprintf(`{id: printer%d, revision: 1, name: P, about: device, source: x, code: ipp, when: [{registered: true, ports: [631]}]}`, i))
	}
	for _, n := range []int{MaxQuestions, MaxQuestions + 1} {
		_, err := Load(strings.NewReader("{format: 2, questions: [" + strings.Join(list[:n], ",") + "]}"))
		if (err == nil) != (n == MaxQuestions) {
			t.Errorf("%d questions: %v", n, err)
		}
	}
	r := &enrichv1.Reading{Kind: enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, Name: "Black"}
	if err := checkReadings(slices.Repeat([]*enrichv1.Reading{r}, MaxReadings+1)); err == nil {
		t.Error("too many readings got through")
	}
	for _, n := range []int{maxDepth - 1, maxDepth} {
		xml := "<a>ok" + strings.Repeat("<b>", n) + strings.Repeat("</b>", n) + "</a>"
		if got := fromXML([]byte(xml), []string{"a"}); (got != nil) != (n < maxDepth) {
			t.Errorf("%d levels of XML: %v", n+1, got)
		}
	}
}

func TestVersionInAnAnswer(t *testing.T) {
	t.Parallel()
	q := Question{Answer: "json", Read: Reading{Version: "v"}}
	for v, want := range map[string]string{"2.0": "2.0", "unknown": ""} {
		if got := q.Understand([]byte(fmt.Sprintf(`{"v":%q}`, v))).GetVersion(); got != want {
			t.Errorf("%q became %q, want %q", v, got, want)
		}
	}
}
