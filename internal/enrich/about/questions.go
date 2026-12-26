package about

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/html/charset"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// MaxAnswer is how much of an answer is read. Nothing of it is kept but the values that a question names: there can be
// names of people in the rest.
const MaxAnswer = 64 << 10

const (
	// MaxQuestions is how many there can be. A job has no room for more.
	MaxQuestions = 100
	// maxDepth and maxName are how many elements can be inside each other in XML, and how long a name is that a place
	// can have.
	maxDepth = 100
	maxName  = 100
)

// Question is a request of its own, to a place that the maker has documented for reading and that takes no login. It's
// only sent where something says already that it fits.
type Question struct {
	ID       string `yaml:"id"`
	Revision uint32 `yaml:"revision"`
	Name     string `yaml:"name"`
	About    string `yaml:"about"`
	// When are the first signs. One of them is enough.
	When []Occasion `yaml:"when"`
	// Code names a protocol that isn't a GET. Then, asking and reading is code, and there's nothing from here to Maker.
	Code string `yaml:"code"`
	// Tells names what else can have said what the answer is for: "os" is the version of the device's system, and "firmware" its firmware.
	// If something has, nobody asks. Printers and visitors aren't asked such a question at all.
	Tells string `yaml:"tells"`
	// Path is what's asked for, with GET.
	Path string `yaml:"path"`
	// Answer is json or xml.
	Answer string `yaml:"answer"`
	// Is are values that have to be in the answer, by their place. Without them it's something else that answered.
	Is map[string]*pattern `yaml:"is"`
	// Read are the places of what it says. A place is the names on the way there, with dots between them. In XML, it begins
	// with the outermost element.
	Read Reading `yaml:"read"`
	// Maker is who made the device, if everything that answers like this is from the same one.
	Maker  string `yaml:"maker"`
	Source string `yaml:"source"`
	Yes    []Said `yaml:"yes"`
	No     []Said `yaml:"no"`

	subject enrichv1.AboutSubject
}

// Reading are places in an answer.
type Reading struct {
	Version  string `yaml:"version"` // an application's
	Maker    string `yaml:"maker"`
	Model    string `yaml:"model"`
	Serial   string `yaml:"serial"`
	Firmware string `yaml:"firmware"`
}

// Occasion is a first sign. Everything in it has to fit.
type Occasion struct {
	// Page is a sign on the page at "/".
	Page *Sign `yaml:"page"`
	// Heard is a kind of service that the device announces. That says nothing about the port, so Ports has to.
	Heard string `yaml:"heard"`
	// Beside is another service open on the same address, such as RTSP on a camera.
	Beside *Sibling `yaml:"beside"`
	// Registered says that a web server on the port is sign enough, because the port is registered for the protocol.
	Registered bool `yaml:"registered"`
	// Ports are where the question goes, the best first.
	Ports []uint16 `yaml:"ports"`
}

// Sibling is another open TCP service on the same address that points to a device's kind.
type Sibling struct {
	Protocol string   `yaml:"protocol"`
	Ports    []uint16 `yaml:"ports"`
}

// Said is an example of an answer, and what's expected of it.
type Said struct {
	Answer   string `yaml:"answer"`
	Version  string `yaml:"version"`
	Maker    string `yaml:"maker"`
	Model    string `yaml:"model"`
	Serial   string `yaml:"serial"`
	Firmware string `yaml:"firmware"`
}

// plain is what a device can say of its maker, model, serial number and firmware. It's shown to people, and ends up in
// lists.
var plain = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} .,:;+~_()/&'-]{0,99}$`)

// codes are the protocols that there's code for, with the ports that are registered for them.
var codes = map[string][]uint16{"ipp": {631}, "onvif": nil, "airplay": nil, "cast": nil, "winrm": nil, "esxi": nil}

// besideProtocols are the sibling services allowed as a first sign, with the ports that point to that kind of device.
var besideProtocols = map[string][]uint16{"rtsp": {554, 8554, 10554}, "vmware-auth": {902}}

var (
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,100}$`)
	place    = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){0,7}$`)
	announce = regexp.MustCompile(`^_[a-z0-9-]{1,62}\._tcp$`)
)

// Questions returns them in their order.
func (s *Set) Questions() []Question { return slices.Clone(s.questions) }

// Asks reports whether something is read by a question of this name, and not on a page.
func (s *Set) Asks(id string) bool {
	return slices.ContainsFunc(s.questions, func(q Question) bool { return q.ID == id })
}

func (q *Question) places() []string {
	list := []string{q.Read.Version, q.Read.Maker, q.Read.Model, q.Read.Serial, q.Read.Firmware}
	for at := range q.Is {
		list = append(list, at)
	}
	return slices.DeleteFunc(list, func(p string) bool { return p == "" })
}

func (q *Question) check() error {
	q.subject = subjects[q.About]
	device := q.subject == enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE
	switch {
	case !ruleID.MatchString(q.ID) || q.Name == "" || q.Revision == 0 || q.Source == "" || q.subject == 0:
		return errors.New("it needs an ID, a name, a revision from 1 on, a source, and what it's about")
	case q.Tells != "" && (!device || q.Tells != "os" && q.Tells != "firmware"):
		return fmt.Errorf("nothing else can have told %q", q.Tells)
	case q.Code != "":
		return q.checkCode()
	case !safePath.MatchString(q.Path) || strings.Contains(q.Path, "..") || strings.Contains(q.Path, "//"):
		return fmt.Errorf("the path %q", q.Path)
	case q.Answer != "json" && q.Answer != "xml":
		return fmt.Errorf("an answer in %q", q.Answer)
	case len(q.When) == 0 || len(q.Is) == 0 || len(q.Yes) == 0 || len(q.No) == 0:
		return errors.New("it needs a first sign, a value that has to be there, and examples of both kinds")
	case device && q.Read.Version != "":
		return errors.New("a device has a firmware and no version")
	case !device && (q.Maker != "" || q.Read.Maker+q.Read.Model+q.Read.Serial+q.Read.Firmware != ""):
		return errors.New("only a device has a maker, a model, a serial number and a firmware")
	case q.Maker != "" && (q.Read.Maker != "" || !plain.MatchString(q.Maker)):
		return errors.New("its maker is either always the same, or in the answer")
	}
	for _, at := range q.places() {
		if !place.MatchString(at) {
			return fmt.Errorf("the place %q", at)
		}
	}
	for at, p := range q.Is {
		if p == nil {
			return fmt.Errorf("%s has no value", at)
		}
	}
	for i, o := range q.When {
		if err := o.check(); err != nil {
			return fmt.Errorf("the first sign %d: %w", i+1, err)
		}
		if o.Registered {
			return fmt.Errorf("the first sign %d: a port says nothing about a web page", i+1)
		}
	}
	for i, x := range q.Yes {
		a := q.Understand([]byte(x.Answer))
		if a == nil || a.GetVersion() != x.Version || a.GetMaker() != x.Maker || a.GetModel() != x.Model || a.GetSerialNumber() != x.Serial || a.GetFirmware() != x.Firmware {
			return fmt.Errorf("the example %d under yes comes out as %v", i+1, a)
		}
	}
	for i, x := range q.No {
		if a := q.Understand([]byte(x.Answer)); a != nil {
			return fmt.Errorf("the example %d under no comes out as %v", i+1, a)
		}
	}
	return nil
}

// checkCode is check for a protocol that there's code for.
func (q *Question) checkCode() error {
	ports, ok := codes[q.Code]
	switch {
	case !ok:
		return fmt.Errorf("there's no code for %q", q.Code)
	case q.subject != enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE:
		return errors.New("such a question is about a device")
	case q.Path+q.Answer+q.Maker != "" || q.Read != (Reading{}) || len(q.Is)+len(q.Yes)+len(q.No) > 0:
		return errors.New("what's asked and read is in the code")
	case len(q.When) == 0:
		return errors.New("it needs a first sign")
	}
	for i, o := range q.When {
		if err := o.check(); err != nil {
			return fmt.Errorf("the first sign %d: %w", i+1, err)
		}
		if o.Registered && slices.ContainsFunc(o.Ports, func(p uint16) bool { return !slices.Contains(ports, p) }) {
			return fmt.Errorf("the first sign %d: not all of the ports %v are registered for it", i+1, o.Ports)
		}
	}
	return nil
}

func (o *Occasion) check() error {
	signs := 0
	for _, is := range []bool{o.Page != nil, o.Heard != "", o.Beside != nil, o.Registered} {
		if is {
			signs++
		}
	}
	if signs != 1 || len(o.Ports) == 0 || slices.Contains(o.Ports, 0) {
		return errors.New("it's either a page, something heard, another open service, or the port itself, with the ports to ask")
	}
	if o.Page != nil {
		if o.Page.empty() || o.Page.groups() != 0 {
			return errors.New("a page needs a sign, without a group")
		}
		for _, x := range ordinary {
			if o.fits(nil, nil, o.Ports[0], x.page(), false) {
				return fmt.Errorf("it fits the page %q, as half of the web servers would", x.Title)
			}
		}
	}
	if o.Heard != "" && (!announce.MatchString(o.Heard) || o.Heard == "_http._tcp" || o.Heard == "_https._tcp") {
		return fmt.Errorf("%q is no kind of service, or one that half of all devices have", o.Heard)
	}
	if o.Beside != nil {
		allowed, ok := besideProtocols[o.Beside.Protocol]
		if !ok || len(o.Beside.Ports) == 0 || slices.ContainsFunc(o.Beside.Ports, func(p uint16) bool { return !slices.Contains(allowed, p) }) {
			return fmt.Errorf("beside %q on %v isn't specific enough", o.Beside.Protocol, o.Beside.Ports)
		}
	}
	return nil
}

// Port is an open TCP service on the address, as a question sees it. An empty Protocol (or "http") is a web server
// that can be asked; any other protocol is a sibling service checked only by Occasion.Beside.
type Port struct {
	Number   uint16
	Protocol string
	Page     *Page
	// ByName says that the page was only reached by a name, and so it's no sign for what's at the address.
	ByName bool
}

func (p Port) isHTTP() bool { return p.Protocol == "" || p.Protocol == "http" }

func (o *Occasion) fits(heard []string, ports []Port, port uint16, p *Page, byName bool) bool {
	if !slices.Contains(o.Ports, port) {
		return false
	}
	if o.Heard != "" {
		return slices.Contains(heard, o.Heard)
	}
	if o.Beside != nil {
		return slices.ContainsFunc(ports, func(s Port) bool {
			return s.Protocol == o.Beside.Protocol && slices.Contains(o.Beside.Ports, s.Number)
		})
	}
	if o.Registered {
		return true
	}
	if byName {
		return false
	}
	p.prepare()
	_, ok := o.Page.fits(p, false)
	return ok
}

// Where returns which of a device's ports the question is for, or -1. It's the first one by the order of the signs and
// of the ports in them, so that it's the same one every time. Ports in skip are left out.
func (q *Question) Where(heard []string, ports []Port, skip ...uint16) int {
	for _, o := range q.When {
		best, bestRank := -1, 0
		for i, p := range ports {
			if !p.isHTTP() || slices.Contains(skip, p.Number) || !o.fits(heard, ports, p.Number, p.Page, p.ByName) {
				continue
			}
			if rank := slices.Index(o.Ports, p.Number); best < 0 || rank < bestRank {
				best, bestRank = i, rank
			}
		}
		if best >= 0 {
			return best
		}
	}
	return -1
}

// New returns an answer that says nothing yet.
func (q *Question) New() *enrichv1.About {
	return &enrichv1.About{Subject: q.subject, Rule: q.ID, Revision: q.Revision, Name: q.Name}
}

// Understand returns what an answer says, or nil if it isn't one that the question is for.
func (q *Question) Understand(b []byte) *enrichv1.About {
	if q.Code != "" {
		return nil
	}
	b = b[:min(len(b), MaxAnswer)]
	var values map[string]string
	if q.Answer == "json" {
		values = fromJSON(b, q.places())
	} else {
		values = fromXML(b, q.places())
	}
	for at, want := range q.Is {
		if v, ok := values[at]; !ok || !want.MatchString(v) {
			return nil
		}
	}
	said := func(at string) string { return Plain(values[at]) } // there's nothing at ""
	out := q.New()
	out.Maker, out.Model, out.SerialNumber, out.Firmware = q.Maker, said(q.Read.Model), said(q.Read.Serial), said(q.Read.Firmware)
	if q.Read.Maker != "" {
		out.Maker = said(q.Read.Maker)
	}
	if v := said(q.Read.Version); looksLikeOne.MatchString(v) {
		out.Version = v
	}
	return out
}

// Plain returns what a device says of its maker, model, serial number or firmware, or nothing if that isn't fit to be shown.
func Plain(v string) string {
	if v = strings.Join(strings.Fields(v), " "); plain.MatchString(v) {
		return v
	}
	return ""
}

// MaxReadings is how many readings a device can have.
const MaxReadings = 40

// label is what a reading can be called. People see it, and it has signs that no model has, such as a trademark's.
var label = regexp.MustCompile(`^[\p{L}\p{N}\p{P}\p{S}][\p{L}\p{M}\p{N}\p{P}\p{S} ]{0,99}$`)

// Label returns what a device calls something that it has a reading for, or nothing if that isn't fit to be shown.
func Label(v string) string {
	if v = strings.Join(strings.Fields(v), " "); label.MatchString(v) {
		return v
	}
	return ""
}

func checkReadings(list []*enrichv1.Reading) error {
	if len(list) > MaxReadings {
		return fmt.Errorf("it has %d readings", len(list))
	}
	for _, r := range list {
		percent := true
		switch r.GetKind() {
		case enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT, enrichv1.ReadingKind_READING_KIND_WASTE_FULL:
		case enrichv1.ReadingKind_READING_KIND_PAGES_PRINTED:
			percent = false
		default:
			return fmt.Errorf("it has a reading of the kind %v", r.GetKind())
		}
		if v := r.GetValue(); v < 0 || percent && v > 100 || r.GetName() != "" && Label(r.GetName()) != r.GetName() || r.GetSomeLeft() && (r.Value != nil || r.GetKind() != enrichv1.ReadingKind_READING_KIND_SUPPLY_LEFT) {
			return fmt.Errorf("the reading %q is %d", r.GetName(), v)
		}
	}
	return nil
}

// JSON returns the texts, numbers and yes-or-nos at some places of a document, for a protocol that there's code for.
func JSON(b []byte, places ...string) map[string]string { return fromJSON(b, places) }

// XML does the same with the first element at each place.
func XML(b []byte, places ...string) map[string]string { return fromXML(b, places) }

// fromJSON reads the texts, numbers and yes-or-nos at some places of a document.
func fromJSON(b []byte, places []string) map[string]string {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var doc map[string]any
	if d.Decode(&doc) != nil {
		return nil
	}
	out := map[string]string{}
	for _, at := range places {
		var v any = doc
		for _, name := range strings.Split(at, ".") {
			switch inside := v.(type) {
			case map[string]any:
				v = inside[name]
			case []any: // a number is a place in a list, and the first one is 0
				i, err := strconv.Atoi(name)
				if v = nil; err == nil && i >= 0 && i < len(inside) {
					v = inside[i]
				}
			default:
				v = nil
			}
		}
		switch v := v.(type) {
		case string:
			out[at] = v
		case json.Number:
			out[at] = v.String()
		case bool:
			out[at] = fmt.Sprint(v)
		}
	}
	return out
}

// fromXML does the same with the first element at each place. Go's reader knows no entities but the usual five, and
// fetches nothing. Whatever isn't on the way to a place is only counted, so that no document takes much more room than
// it has itself.
func fromXML(b []byte, places []string) map[string]string {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) { return charset.NewReaderLabel(label, r) }
	leads, wanted := map[string]bool{}, map[string]bool{}
	for _, at := range places {
		wanted[at] = true
		for i, c := range at {
			if c == '.' {
				leads[at[:i]] = true
			}
		}
		leads[at] = true
	}
	out := map[string]string{}
	done := map[string]bool{} // the first one has ended
	way := []string{""}       // the places of the elements that are open, for as long as they lead anywhere
	beside := 0               // how many are open inside those that don't
	for {
		t, err := d.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out
			}
			return nil // half a document can end in the middle of a value
		}
		at := way[len(way)-1]
		switch t := t.(type) {
		case xml.StartElement:
			if len(way)+beside > maxDepth {
				return nil
			}
			next := ""
			if beside == 0 && len(t.Name.Local) <= maxName && !strings.Contains(t.Name.Local, ".") {
				next = strings.TrimPrefix(at+"."+t.Name.Local, ".")
			}
			if !leads[next] {
				beside++
				continue
			}
			way = append(way, next)
			if wanted[next] && !done[next] {
				out[next] = ""
			}
		case xml.EndElement:
			if beside > 0 {
				beside--
				continue
			}
			if wanted[at] {
				done[at] = true
			}
			way = way[:len(way)-1]
		case xml.CharData:
			if beside == 0 && wanted[at] && !done[at] && len(out[at]) < 1000 {
				out[at] += string(t[:min(len(t), 1000)])
			}
		}
	}
}

// PageOf is the page of a web server as a worker has described it.
func PageOf(s *enrichv1.Service) *Page {
	p := &Page{Title: s.GetHttp().GetTitle(), HTML: s.GetHttp().GetHtml(), Header: http.Header{}}
	for i, line := range strings.Split(s.GetData(), "\n") {
		if name, value, ok := strings.Cut(line, ":"); ok && i > 0 {
			p.Header.Add(name, strings.TrimSpace(value))
		}
	}
	if icon := s.GetHttp().GetFavicon(); icon != nil {
		hash := icon.GetHash()
		p.Icon = &hash
	}
	return p
}
