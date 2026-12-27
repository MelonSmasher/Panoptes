// Package classify works out what kind of device something is, from what it says about itself and
// what was found on it.
//
// The rules are data, in the directory rules, and rules/README.md says how to write one. This
// package reads them and weighs what they say. It has no I/O and no clock, and the same evidence
// always gives the same answer.
//
// # What a device can do
//
// Devices may lie. One can choose its own type, by saying what a device of that type says. It
// can't change another's, as long as Evidence only has what the device itself said, and what
// Panoptes found by asking it. Whoever fills in Evidence has to see to that: an announcement about
// a device isn't always from the device.
//
// Text is matched in linear time, and there's a limit to how much of the evidence is read.
package classify

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
)

// Unknown is what a device is that no rule is sure enough about.
const Unknown = ""

// General is the type of a computer. Everything has an operating system, so evidence for it
// only counts as long as nothing says that the device is something more specific.
const General = "general purpose"

// types are Nmap's names for kinds of devices (https://nmap.org/book/osdetect-device-types.html), with what they mean
// here. Nmap has none for 3D printers.
var types = map[string]string{
	"3D printer":        "makes things out of plastic, resin or metal",
	General:             "a computer: a desktop, a laptop, a server or a virtual machine",
	"bridge":            "joins two networks or two media, such as a powerline adapter",
	"broadband router":  "connects a home or a small office to its provider",
	"firewall":          "decides what traffic may pass",
	"game console":      "a video game console",
	"hub":               "repeats everything on all of its ports",
	"load balancer":     "spreads traffic over several servers",
	"media device":      "a television, a speaker, a streaming player, a projector and the like",
	"PBX":               "a telephone system",
	"PDA":               "a tablet, an e-reader or another handheld that isn't a telephone",
	"phone":             "a mobile telephone",
	"power-device":      "a UPS, a power strip, an inverter and the like",
	"printer":           "a printer, or a machine that prints among other things",
	"print server":      "connects a printer to the network",
	"proxy server":      "makes requests for others",
	"remote management": "manages another machine, such as the controller on a server's board",
	"router":            "passes packets between networks",
	"security-misc":     "a security device that's no firewall, such as an alarm panel or a mail filter",
	"specialized":       "made for one purpose that has no type of its own: smart home, industry, medicine",
	"storage-misc":      "stores data for others, such as a NAS",
	"switch":            "a network switch",
	"telecom-misc":      "telephone equipment that's no PBX",
	"terminal":          "a thin client",
	"terminal server":   "puts serial ports on the network",
	"VoIP adapter":      "connects ordinary telephones to a network",
	"VoIP phone":        "a desk telephone on the network",
	"WAP":               "a wireless access point",
	"webcam":            "any camera, also a doorbell with one",
}

// Types returns all types, in alphabetical order.
func Types() []string {
	list := make([]string, 0, len(types))
	for t := range types {
		list = append(list, t)
	}
	slices.SortFunc(list, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return list
}

// ParseType returns a type as it's spelled in Types, whatever the case.
func ParseType(s string) (string, bool) {
	for t := range types {
		if strings.EqualFold(t, s) {
			return t, true
		}
	}
	return "", false
}

// Describe says what a type means.
func Describe(t string) string { return types[t] }

// Evidence is what's known about a device. Everything can be empty.
type Evidence struct {
	// Vendors are who the device's hardware addresses are registered to.
	Vendors []string
	// Randomized says that every address of it is made up, as phones and laptops do.
	Randomized bool
	// Guests are the hypervisors that give their guests addresses like the device's own, as keys of Hypervisors. It's empty if
	// one of its addresses belongs to hardware: a computer that runs virtual machines has some like theirs as well.
	Guests []string
	// Names are what it calls itself, and what the DNS has for it.
	Names []string
	// Given is the name that a user gave it.
	Given string
	// Chosen is what a user said about it, by fact. It comes before everything else.
	Chosen map[string]string

	// DHCP are its last requests that weren't the same, of each of its hardware addresses.
	DHCP     []DHCP
	DHCPv6   []DHCPv6
	MDNS     []MDNS
	UPnP     []UPnP
	Services []Service
	// Answers are what it said when it was asked who it is.
	Answers []Answer
	// Proxies are signs that it answers for others, each once.
	Proxies []Proxy
	// Neighbors is how it introduces itself to the switch that it's plugged into.
	Neighbors []Neighbor
	// MED is what it tells that switch over LLDP-MED, the last that was heard. It's one or none: with two versions of its
	// software, nobody would know which one it has.
	MED  []MED
	SNMP SNMP
	// AnswersAs is what a device that's read by itself has given values for over SNMP: printer, ups or storage. Empty if
	// it never has. It's not what somebody took it for: a printer that's asked for its battery has none.
	AnswersAs string
	// Interfaces are what it calls those that say something about what it runs on, if it's polled: "vmxnet3 Ethernet Adapter".
	Interfaces []string
	// Directory is what a directory says about it. It's nil unless the device is certainly one of the computers there.
	Directory *Directory
	// PolledAt is when it last said what's in SNMP.
	PolledAt time.Time
	// Now is the time to judge by how old something is. If it isn't set, nothing is old.
	Now time.Time
	// Units are what it's made of, if it's polled and says so: one, or several that are stacked.
	Units []Unit
	// These are what a polled device was seen to do and to have. Every device answers when it's asked for
	// its tables, so only what's in them counts.
	//
	// It Forwards if it has learned where other machines are plugged in, and it Routes if it knows
	// neighbors in several of its own networks. It has Radios if several of its interfaces are radios that
	// are on: a computer has one. And it has Ports if several are numbered like 0/3, as a computer's never
	// are.
	Forwards, Routes, Radios, Ports bool
	// Gateway says that an eye on its network has it for the default gateway. That's what others do with it, and not
	// what it says itself, so whoever fills this in has to see to it that nobody gets there by taking an address over.
	Gateway bool
}

// Origin is where a piece of evidence came from.
type Origin struct {
	// Clue names it, for whoever filled in the evidence. Empty if nobody has to find it again.
	Clue string
	// At is when it was last seen or heard. It can be a day late.
	At time.Time
}

func (o Origin) origin() Origin { return o }

// Directory is what Active Directory has heard from a computer about its system.
type Directory struct {
	System string // Windows Server 2016 Standard
	Build  int
	// SignedInAt is when the device last signed in to the network with the account of that computer. It's zero if that isn't how it's known
	// which computer it is, but by what it says itself.
	SignedInAt time.Time
}

// DHCP is what a device said when it asked for an address.
type DHCP struct {
	Class   string // option 60
	Options string // the options that it asked for, in order: 1,3,6,15
	Origin
}

// DHCPv6 is what a device said directly on its link when it asked for an IPv6 address or settings.
type DHCPv6 struct {
	Enterprise string // option 16 enterprise number, such as 311
	Class      string // option 16 vendor class string
	Options    string // option 6 (ORO), in order: 23,24,39,17
	Origin
}

// MDNS is a service that the device announced over mDNS.
type MDNS struct {
	Service string // such as _ipp._tcp
	Name    string
	Text    map[string]string // its TXT record. The keys are in lower case.
	Origin
}

// UPnP is something that the device announced over SSDP.
type UPnP struct {
	Type   string // such as urn:schemas-upnp-org:device:MediaRenderer:1
	Server string
	// From the description that a worker fetched, if one did.
	Manufacturer, Model string
	Origin
}

// Answer is what a device said about itself when a worker asked, at a place that its maker has for that.
type Answer struct {
	Rule                   string
	Maker, Model, Firmware string
	// Version is the one of its system, if the question was for that.
	Version string
	// Proxied says that the answer came through a program that passes on what others say. Then it can be about another
	// device. Some have such a program built in.
	Proxied bool
	Origin
}

// Service is a port that a worker found open.
type Service struct {
	Port        int
	UDP         bool
	Protocol    string
	Product     string
	OS          string
	App         string   // rule ID from internal/enrich/about when not behind a proxy
	Version     string   // its version, if the page said it
	Title       string   // of the web page
	Server      string   // the web server's header
	Cert        string   // the subject of the certificate
	Issuer      string   // and who issued it
	Text        string   // the banner
	Hassh       string   // SSH server HASSH fingerprint
	KeyType     string   // SSH host key type
	Kex         []string // SSH key exchange algorithms
	HostKeys    []string // SSH host key algorithms
	Ciphers     []string // SSH encryption algorithms
	MACs        []string // SSH MAC algorithms
	SMBVersions []string // negotiated SMB versions, such as 3.0.2
	SMBSigning  string   // off, optional or required
	// Behind says that a proxy on this port surely passes on what something behind it says: see package proxies. Then only the
	// port and the certificate are the device's.
	Behind bool
	Origin
}

// Neighbor is what a device says over LLDP or CDP.
type Neighbor struct {
	Name, Description string
	Capabilities      []string // bridge, router, telephone, wlan_access_point, …
	Origin
}

// MED is what a telephone, an access point or a dock says over LLDP-MED, in fields that are there for that.
type MED struct {
	Class                                 int // 1 to 3 for an endpoint, 4 for a switch or an access point, 0 if it doesn't say
	Maker, Model, Firmware, Serial, Asset string
	Origin
}

// SNMP is what a polled device says about itself.
type SNMP struct {
	Name, Description string
	ObjectID          string // sysObjectID, such as 1.3.6.1.4.1.9.1.1208
}

// Limits on how much of a device's evidence is read. A device can make up as much as it likes.
const (
	maxItems = 200       // of a kind
	maxText  = 1024      // in one text
	maxTotal = 128 << 10 // in all texts
)

// Decision is what a device is.
type Decision struct {
	// Type is Unknown if nothing was sure enough.
	Type string
	// Confidence is between 0 and 1. For an unknown device, it's that of the best guess.
	Confidence float64
	// Rule is the one that said the most for Type. Empty for an unknown device.
	Rule string
	// Reasons are all the rules that fit, also those for other types, the strongest first.
	Reasons []Reason
	// Facts are what's known besides the type. One that isn't known isn't in here.
	Facts []Fact
	// Again is when the answer could be another one, though nothing new has come: something is too old then to count
	// against what came after it. Zero: never.
	Again time.Time
}

// Fact returns one of the facts, or nil if it isn't known.
func (d *Decision) Fact(name string) *Fact {
	if i := slices.IndexFunc(d.Facts, func(f Fact) bool { return f.Fact == name }); i >= 0 {
		return &d.Facts[i]
	}
	return nil
}

// Reason is a rule that fitted.
type Reason struct {
	Rule     string  `json:"rule"`
	Type     string  `json:"type"`
	Strength float64 `json:"strength"`
	// Because is the evidence that it fitted, such as `mdns.service "_ipp._tcp"`.
	Because []string `json:"because"`
	// Overruled says that it didn't count, because of a rule that knows better.
	Overruled bool `json:"overruled,omitempty"`
}

const (
	// enough is the least confidence with which a device gets a type. A wrong one is worse than
	// none.
	enough = 0.6
	// specific is how sure a more specific type has to be for General not to count.
	specific = 0.6
)

// Classify weighs all rules.
//
// Rules for one type support each other if they look at different things: two that both only look
// at the DHCP request are one piece of evidence, and the stronger counts. Then the types compete.
// It's Dempster's rule of combination, for hypotheses that exclude each other: a type is as likely
// as it's right and all others are wrong.
func (s *Set) Classify(e Evidence) Decision {
	all := newMatcher(e, s.keys)
	m, changed := all.withoutBehind()
	d := s.classify(m, all, changed)
	// An ONVIF answer from a gateway, forwarding device, server or storage box may come from a camera behind a port
	// forward or bridge; mark only onvif-camera answers as proxied after d.Type is known so the device's own answers
	// stay certain and don't cancel out with an ONVIF answer behind it.
	if m.Gateway || slices.Contains(passesOn, d.Type) || d.Type == General || d.Type == "storage-misc" {
		for i := range m.Answers {
			if m.Answers[i].Rule == "onvif-camera" {
				m.Answers[i].Proxied = true
			}
		}
	}
	var says []said
	for i := range s.rules {
		r := &s.rules[i]
		if r.Says == nil {
			continue
		}
		if because, x, ok := r.matches(m); ok {
			says = append(says, said{r, because, r.Says.fill(x.parts), x.from, x.mixed})
		}
	}
	d.Facts, d.Again = facts(m, says, d.Type)
	return d
}

// classify works out the type. all has what's said of things behind a port as well.
func (s *Set) classify(m, all matcher, changed bool) Decision {
	var d Decision
	var fired []*Rule
	var behind []Reason
	for i := range s.rules {
		r := &s.rules[i]
		if r.Says != nil {
			continue
		}
		because, _, ok := r.matches(m)
		if !ok {
			if !changed {
				continue
			}
			if because, _, ok = r.matches(all); !ok {
				continue
			}
			if r.Type != General { // what passes on is a program on a computer, so that's right either way
				// It counts for nothing, but whoever keeps away from machines and medical devices has to know of it.
				behind = append(behind, Reason{Rule: r.ID, Type: r.Type, Strength: r.strength(), Because: because, Overruled: true})
				continue
			}
		}
		fired = append(fired, r)
		d.Reasons = append(d.Reasons, Reason{Rule: r.ID, Type: r.Type, Strength: r.strength(), Because: because})
	}
	for i := range d.Reasons {
		for _, r := range fired {
			if slices.Contains(r.Over, d.Reasons[i].Type) {
				d.Reasons[i].Overruled = true
			}
		}
	}

	s.yield(fired, d.Reasons)
	support := s.support(fired, d.Reasons)
	if withoutGeneral(support) {
		for i := range d.Reasons {
			if d.Reasons[i].Type == General {
				d.Reasons[i].Overruled = true
			}
		}
	}
	d.Reasons = append(d.Reasons, behind...)
	slices.SortStableFunc(d.Reasons, func(a, b Reason) int { return cmp.Or(cmp.Compare(b.Strength, a.Strength), cmp.Compare(a.Rule, b.Rule)) })

	best := bestOf(support, func(string) bool { return true })
	if best == "" {
		return d
	}
	sure := share(support, best)
	d.Confidence = math.Floor(sure*100+1e-9) / 100
	if sure < enough {
		return d
	}
	d.Type = best
	d.Rule = d.Reasons[slices.IndexFunc(d.Reasons, func(r Reason) bool { return r.Type == best && !r.Overruled })].Rule
	return d
}

// yield overrules the rules that yield to others, if those settle on something else than a computer.
func (s *Set) yield(fired []*Rule, reasons []Reason) {
	firm := slices.Clone(reasons)
	for i, r := range fired {
		firm[i].Overruled = firm[i].Overruled || r.Yields
	}
	support := s.support(fired, firm)
	withoutGeneral(support)
	best := bestOf(support, func(string) bool { return true })
	if best == "" || best == General || share(support, best) < enough {
		return
	}
	for i, r := range fired {
		if r.Yields && r.Type != best {
			reasons[i].Overruled = true
		}
	}
}

// withoutGeneral takes General out if something more specific is likely, and says whether it is.
func withoutGeneral(support map[string]float64) bool {
	if best := bestOf(support, func(t string) bool { return t != General }); support[best] < specific {
		return false
	}
	delete(support, General)
	return true
}

// support returns how much there is for each type, on its own.
func (s *Set) support(fired []*Rule, reasons []Reason) map[string]float64 {
	var votes []vote
	for i, r := range fired {
		if !reasons[i].Overruled {
			votes = append(votes, vote{r.Type, reasons[i].Strength, r.sources, r.Group})
		}
	}
	return weigh(votes)
}

// vote is what a rule says for one of several things that a device could be.
type vote struct {
	key      string
	strength float64
	sources  source
	group    string // two votes of one group mix up the same things, so they count once
}

// weigh returns how much there is for each thing, on its own. Of several votes that only look at the same, the strongest
// counts.
func weigh(votes []vote) map[string]float64 {
	votes = slices.Clone(votes)
	slices.SortStableFunc(votes, func(a, b vote) int { return cmp.Compare(b.strength, a.strength) })
	against, used := map[string]float64{}, map[string]source{}
	type member struct{ key, group string }
	counted := map[member]bool{}
	for _, v := range votes {
		if v.sources&^used[v.key] == 0 || v.group != "" && counted[member{v.key, v.group}] {
			continue
		}
		counted[member{v.key, v.group}] = true
		if _, ok := against[v.key]; !ok {
			against[v.key] = 1
		}
		against[v.key] *= 1 - v.strength
		used[v.key] |= v.sources
	}
	support := map[string]float64{}
	for t, a := range against {
		support[t] = 1 - a
	}
	return support
}

func bestOf(support map[string]float64, want func(string) bool) string {
	best := ""
	for t, v := range support {
		if want(t) && (best == "" || v > support[best] || v == support[best] && t < best) {
			best = t
		}
	}
	return best
}

// share is how likely one type is among all.
func share(support map[string]float64, t string) float64 {
	odds := func(v float64) float64 { return v / (1 - v) } // no rule is ever sure
	total := 1.0
	for _, k := range slices.Sorted(keysOf(support)) {
		total += odds(support[k])
	}
	return odds(support[t]) / total
}

func keysOf(m map[string]float64) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}
