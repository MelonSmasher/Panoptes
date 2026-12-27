package classify

import (
	"bytes"
	"cmp"
	_ "embed" // for the list of makers
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/melonsmasher/panoptes/internal/oui"
)

// Many routers and access points need more addresses than they have: one for each network that they serve. They take
// a block of their maker's, and set the bit that says "locally administered". 00:00:5e turns into 02:00:5e. The
// registry has nothing to say about such an address, but the block without that bit gives a hint of who made it.
//
// It's only a hint. A phone makes its addresses up, and by chance some of them look just like that: about one in
// 540. So something else has to fit as well, which the device says itself, and never at a phone.

//go:embed makers.yaml
var makerFile []byte

// maker is a company that makes network gear. The file says what its fields are for.
type maker struct {
	Registered patterns `yaml:"registered"`
	Says       patterns `yaml:"says"`
	Enterprise numbers  `yaml:"enterprise"`
	Phones     bool     `yaml:"phones"`
	Broad      bool     `yaml:"broad"`
	Name       string   `yaml:"name"`
}

// numbers is one, or several.
type numbers []int

// UnmarshalYAML implements yaml.Unmarshaler.
func (l *numbers) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = make(numbers, 1)
		return n.Decode(&(*l)[0])
	}
	return n.Decode((*[]int)(l))
}

var makers = sync.OnceValue(func() []maker {
	all, err := loadMakers(makerFile)
	if err != nil {
		panic(err) // the tests load them too
	}
	return all
})

func loadMakers(raw []byte) (all []maker, err error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&all); err != nil {
		return nil, fmt.Errorf("classify: makers: %w", err)
	}
	for i := range all {
		m := &all[i]
		if len(m.Says) == 0 || len(m.Registered) == 0 && len(m.Enterprise) == 0 {
			return nil, fmt.Errorf("classify: maker %d: %w", i+1, errors.New("it takes a registered name or a number, and what its devices say"))
		}
		m.Name = cmp.Or(m.Name, m.Says[0].written)
	}
	return all, nil
}

// gear are the types of what makers of network gear make.
var gear = []string{"bridge", "broadband router", "firewall", "hub", "load balancer", "router", "switch", "WAP"}

// whatGatewaysSay is UPnP's type for a router that opens ports on request.
var whatGatewaysSay = patterns{compile("device:InternetGatewayDevice")}

// MakesNetworkGear says whether a company makes routers, switches or access points. The name is the one that it
// registered.
func MakesNetworkGear(registered string) bool { return makerOf(registered) != nil }

// GearMaker returns the name of the company that has registered a MAC block under that name if it makes routers, switches or access points, as
// GearMakerByNumber has it, or "".
func GearMaker(registered string) string {
	if m := makerOf(registered); m != nil {
		return m.Name
	}
	return ""
}

// GearMakerByNumber returns the name of the company with an enterprise number that makes routers, switches or access
// points, or "" if it's none of those.
func GearMakerByNumber(enterprise int) string {
	all := makers()
	if i := slices.IndexFunc(all, func(m maker) bool { return slices.Contains(m.Enterprise, enterprise) }); i >= 0 {
		return all[i].Name
	}
	return ""
}

func makerOf(registered string) *maker {
	all := makers()
	if i := slices.IndexFunc(all, func(m maker) bool { return m.Registered.fit(registered) }); i >= 0 {
		return &all[i]
	}
	return nil
}

// MakerMatcher checks whether a device was probably made by a company whose MAC block it uses, reusing one cut copy of
// the evidence across all of the device's addresses.
type MakerMatcher struct {
	x      matcher
	isGear bool
	phone  bool
	other  bool
}

// NewMakerMatcher prepares the evidence once for checking any number of locally administered addresses.
func NewMakerMatcher(e Evidence, d Decision) *MakerMatcher {
	isGear := slices.Contains(gear, d.Type)
	x, _ := newMatcher(e, nil).withoutBehind()
	return &MakerMatcher{
		x:      x,
		isGear: isGear,
		phone:  d.hints("phone", "PDA"),
		other:  d.Type != Unknown && !isGear || d.hints(General),
	}
}

// ProbablyMadeBy reports whether the device was probably made by the company. See the top-level ProbablyMadeBy.
func (mm *MakerMatcher) ProbablyMadeBy(registered, name string) (because string, ok bool) {
	m := makerOf(registered)
	if m == nil || mm.phone || m.Phones && !mm.isGear {
		return "", false
	}
	t, none := trail{}, taken{}
	if slices.Contains(mm.x.Vendors, name) {
		t.add("vendor", name)
		return t[0], true
	}
	x := mm.x
	if one(&t, &none, x.UPnP, func(u UPnP) []check { return []check{words("upnp.manufacturer", m.Says, u.Manufacturer)} }) ||
		one(&t, &none, x.UPnP, func(u UPnP) []check { return []check{words("upnp.model", m.Says, u.Model)} }) ||
		one(&t, &none, x.Neighbors, func(n Neighbor) []check { return []check{words("lldp.description", m.Says, n.Description)} }) ||
		one(&t, &none, []SNMP{x.SNMP}, func(s SNMP) []check {
			return []check{{"snmp.object_id", s.ObjectID, true, m.Enterprise.under(s.ObjectID), nil}}
		}) ||
		one(&t, &none, []SNMP{x.SNMP}, func(s SNMP) []check { return []check{words("snmp.description", m.Says, s.Description)} }) ||
		one(&t, &none, x.Services, func(s Service) []check { return []check{words("title", m.Says, s.Title)} }) ||
		one(&t, &none, x.Services, func(s Service) []check { return []check{words("cert", m.Says, s.Cert)} }) {
		return t[0], true
	}
	switch {
	case mm.other:
		return "", false
	case one(&t, &none, x.UPnP, func(u UPnP) []check { return []check{words("upnp.type", whatGatewaysSay, u.Type)} }):
		return t[0], true
	case x.Gateway:
		return "gateway", true
	case x.Routes:
		return "routes", true
	}
	return "", false
}

// ProbablyMadeBy says whether a device was probably made by the company that has the block of one of its addresses, once
// the bit for locally administered ones is taken away. It returns the evidence for that, such as
//
//	upnp.manufacturer "Ubiquiti Networks"
//
// registered is the company's name as it registered it, and name the way that Evidence.Vendors has it. d is what the
// rules say about the device.
//
// It takes a company that makes network gear, and one of these:
//
//   - another address of the device is from a block of that company, without any change
//   - the device names the company or one of its products: over UPnP, LLDP or CDP, when it's polled, or on a web page
//   - the device is a gateway: it says so over UPnP, an eye's host has it for its default gateway, or it's polled and
//     knows the neighbors on several networks
//
// None of that counts at a phone. Some companies make those as well, and then what the device says isn't enough, unless
// it's known to be network gear. Being a gateway isn't enough for a computer: people build routers of those, too, and
// then the address is anybody's.
func ProbablyMadeBy(registered, name string, e Evidence, d Decision) (because string, ok bool) {
	m := makerOf(registered)
	isGear := slices.Contains(gear, d.Type)
	if m == nil || d.hints("phone", "PDA") || m.Phones && !isGear {
		return "", false
	}
	if slices.Contains(e.Vendors, name) {
		t := trail{}
		t.add("vendor", name)
		return t[0], true
	}
	return NewMakerMatcher(e, d).ProbablyMadeBy(registered, name)
}

// hints says whether a rule that's enough on its own said that the device is one of these, even if others knew better.
func (d Decision) hints(types ...string) bool {
	return slices.ContainsFunc(d.Reasons, func(r Reason) bool { return r.Strength >= strengths["likely"] && slices.Contains(types, r.Type) })
}

// MakerByNumber returns the name of the company that has the number in a sysObjectID, if it makes network gear. Many
// devices have the number of whoever made their chip or their software, so it's a hint of who made them, and no more.
func MakerByNumber(oid string) string {
	all := makers()
	if i := slices.IndexFunc(all, func(m maker) bool { return m.Enterprise.under(oid) }); i >= 0 {
		return all[i].Name
	}
	return ""
}

// makerCalled returns what people call a company that a device names, such as Ubiquiti for "Ubiquiti Networks, Inc.".
// The brand counts, so it's never another one of the same owner: the first registered name is the brand's own.
func makerCalled(name string) string {
	name = oui.Clean(name)
	if called := knownCompanies().called(name); called != "" {
		return called
	}
	all := makers()
	if i := slices.IndexFunc(all, func(m maker) bool {
		return len(m.Registered) > 0 && m.Registered[:1].fit(name) || len(m.Registered) == 0 && m.Says.fit(name)
	}); i >= 0 {
		return all[i].Name
	}
	return name
}

// makerTyped returns a company that a person names. It stays as they wrote it, unless it's only another spelling of one
// that others of its things have: HP for "hewlett-packard", and Dell for "dell inc.".
func makerTyped(typed string) string {
	name := oui.Clean(typed)
	if called, ok := knownCompanies().names[plainly(name)]; ok {
		return called
	}
	for _, m := range makers() {
		if plainly(m.Name) == plainly(name) {
			return m.Name
		}
	}
	x := knownCompanies().whole[strings.ToLower(strings.ReplaceAll(name, "-", " "))]
	if x.name != "" && (strings.HasPrefix(strings.ToLower(name), strings.ToLower(x.name)+" ") || strings.EqualFold(x.name, initials(name))) {
		return x.name
	}
	return typed
}

// initials returns the first letter of each word.
func initials(name string) string {
	var out strings.Builder
	for _, w := range strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == '-' }) {
		first, _ := utf8.DecodeRuneInString(w)
		out.WriteRune(first)
	}
	return out.String()
}

// MakesMuchElse says whether a maker of network gear has many other products, or makes them for others, so that its name
// alone doesn't tell what a device is. The name is the one that it registered.
func MakesMuchElse(registered string) bool {
	m := makerOf(registered)
	return m != nil && (m.Phones || m.Broad)
}

// under says whether an object ID is one of these companies'.
func (l numbers) under(oid string) bool {
	rest, ok := strings.CutPrefix(oid, "1.3.6.1.4.1.")
	first, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(first)
	return ok && err == nil && slices.Contains(l, n)
}
