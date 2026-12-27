package classify

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The facts about a device besides its type.
const (
	Maker    = "maker"    // Ubiquiti
	Model    = "model"    // USW-Example-24-PoE
	Firmware = "firmware" // 1.2.3
	OS       = "os"       // unifi: a key of Systems
	// These two are only to show and to find. They never say which device something is.
	Serial = "serial"
	Asset  = "asset" // what its owner calls it, such as the number on a sticker
)

// Certainly is how sure something has to be to be said without "probably".
const Certainly = 0.9

// Fact is something that's known about a device besides its type.
//
// Systems are weighed against each other, as types are. For the others, the best source that says anything wins: two
// that spell a model differently don't speak against each other.
type Fact struct {
	Fact string
	// Value is empty if there are several.
	Value string
	// Several are the values of the units of a stack that aren't all the same. For a system, it says two different
	// things, both for good reason.
	Several []string
	// Confidence is between 0 and 1. Anything below 0.6 isn't a fact.
	Confidence float64
	// Probably says that people should hear that it isn't certain.
	Probably bool
	// Version is a system's, such as 12 for Debian, if it's known. A device's Firmware is apart from that.
	Version string
	// On is for a system that's built on another one: that one's key, and OnVersion its version, such as linux and
	// 3.9.8. Only what the device said is in here.
	On, OnVersion string
	// Clue is what it came from: ClueSNMP, ClueUnits, or whatever Origin.Clue was.
	Clue string
	// Rule is the one that said the most for it. It's empty if it didn't take one.
	Rule string
	// Reasons are what speaks for it, and for others of its kind, the strongest first.
	Reasons []FactReason
}

// What a fact came from. The page shows when that was last read.
const (
	ClueSNMP  = "snmp"  // what it says about itself when it's polled
	ClueUnits = "units" // what it says it's made of, in the ENTITY-MIB
	ClueUser  = "user"  // somebody said so
	// ClueNeighbor is what it said to the switch that it's plugged into.
	ClueNeighbor = "neighbor"
	// ClueDirectory is what Active Directory has heard from it.
	ClueDirectory = "directory"
)

// ByDirectory is the ID of what isn't a rule by itself: which Windows a device has, by a directory.
const ByDirectory = "windows-by-directory"

// WhyByDirectory is why that's right.
const WhyByDirectory = "Active Directory has a computer with the full name that it says itself, and a build that fits."

// BySignIn is the same for a device that has signed in to the network as a computer of the directory, and WhyBySignIn why that's right.
const (
	BySignIn    = "windows-by-sign-in"
	WhyBySignIn = "Active Directory says so, and the computer has signed in to the network with its own account."
)

// ToldOverMED is what the IDs of the rules begin with that take something from LLDP-MED.
const ToldOverMED = "tells-its-switch-"

// FactReason is something that speaks for a value of a fact.
type FactReason struct {
	Rule     string   `json:"rule,omitempty"`
	Says     string   `json:"says"`
	Strength float64  `json:"strength"`
	Because  []string `json:"because"`
	// Overruled says that it didn't count, because something knows better.
	Overruled bool `json:"overruled,omitempty"`
	// Version is the one of the system that this reason has given, whether or not it's the one that counts.
	Version string `json:"version,omitempty"`
}

// Unit is a part of a device, by the ENTITY-MIB: a whole one that others are stacked with, or the only one.
type Unit struct {
	Model    string
	Software string // what it runs. Its firmware is often the boot loader's, and nobody asks for that.
	// Part is the number that it's ordered by, if that's what the ENTITY-MIB has for its model.
	Part string
}

var extremePart = regexp.MustCompile(`^[0-9]{6}-[0-9]{2}(-[0-9A-Z]{1,4})?$`)

// UnitModel tells a unit's model from its part number. In entPhysicalModelName, Extreme's switches have a part number, such
// as 800999-00-01, and the model is in entPhysicalDescr: X000V-48x. That goes for each member of a stack. If the
// description isn't a model either, there's only the part number.
func UnitModel(objectID, model, description string) (name, part string) {
	if model = strings.TrimSpace(model); !strings.HasPrefix(objectID, "1.3.6.1.4.1.1916.") || !extremePart.MatchString(model) {
		return model, ""
	}
	name = strings.TrimSuffix(strings.TrimSpace(description), "-SwitchEngine")
	if strings.ContainsAny(name, " \t") || !strings.ContainsAny(name, "0123456789") || extremePart.MatchString(name) {
		name = ""
	}
	return name, model
}

// said is a rule with says that fitted.
type said struct {
	rule    *Rule
	because []string
	says    map[string]string // by fact, and "version" for the system's
	from    Origin
	mixed   bool // the system is what several different ones have in common
}

// recent is how long something counts about a system once something newer says otherwise. Machines get another system, and
// two laptops can share a dock with a network card.
const recent = 7 * 24 * time.Hour

// facts works out everything but the type, which it has to know. It also says when to look again.
func facts(m matcher, all []said, typ string) ([]Fact, time.Time) {
	out := []Fact{}
	var lost map[string][]FactReason
	add := func(f *Fact) {
		if f != nil {
			f.Reasons = append(f.Reasons, lost[f.Fact]...)
			out = append(out, *f)
		}
	}
	system, counts, again := weighSystems(m, all, typ)
	system = m.bySignIn(system, all, counts)
	// What was said along with another system isn't about this one. If it says two things, nobody knows whose that is.
	var rest []said
	two := system != nil && len(system.Several) > 0
	for i, x := range all {
		if x.says[OS] == "" || counts[i] && !two {
			rest = append(rest, x)
		}
	}
	byNumber := madeByNumber(m)
	// MikroTik's system on x86 or CHR sends MikroTik's enterprise number from hardware MikroTik didn't make.
	if byNumber != nil && byNumber.Value == "MikroTik" && slices.ContainsFunc(rest, func(x said) bool {
		return x.rule.ID == "routeros-on-a-computer" || x.rule.ID == "routeros-on-a-computer-by-lldp" //nolint:misspell // rule name
	}) {
		byNumber = nil
	}
	runs := chosen(m, OS, system) // a person's word on that it's a computer counts too
	rest, lost = belowOthers(m, all, rest, runs)
	rest = withoutCards(rest, system, typ, byNumber)
	maker, model := m.pick(Maker, rest, nil, byNumber, false), m.pick(Model, rest, m.Units, nil, chipMakers.under(m.SNMP.ObjectID))
	if maker != nil && model != nil { // "HP LaserJet", by HP
		if n := len(maker.Value) + 1; len(model.Value) > n && strings.EqualFold(model.Value[:n], maker.Value+" ") {
			model.Value = model.Value[n:]
		}
	}
	// Which model it is was said along with who made it, and somebody says that this isn't true.
	if by := m.Chosen[Maker]; by != "" && maker != nil && model != nil && maker.Rule != "" && maker.Rule == model.Rule && !strings.EqualFold(by, maker.Value) {
		model = nil
	}
	add(chosen(m, Maker, maker))
	add(chosen(m, Model, model))
	add(m.pick(Firmware, rest, m.Units, nil, false))
	add(m.pick(Serial, rest, nil, nil, false))
	add(m.pick(Asset, rest, nil, nil, false))
	add(runs)
	add(chosen(m, Virtual, virtual(all, runs)))
	add(chosen(m, ReverseProxy, reverseProxy(m.Proxies, m.Gateway || slices.Contains(passesOn, typ))))
	return out, again
}

// chosen returns what a user said, with what the rules say as the reasons, or else what they work out.
func chosen(m matcher, fact string, worked *Fact) *Fact {
	v := m.Chosen[fact]
	if v == "" {
		return worked
	}
	f := &Fact{Fact: fact, Value: v, Confidence: 1, Clue: ClueUser}
	if worked != nil {
		f.Reasons = worked.Reasons
		// A choice confirms the system name only.
		if worked.Value == v && !worked.Probably && fact != Virtual {
			f.Version, f.On, f.OnVersion = worked.Version, worked.On, worked.OnVersion
		}
	}
	return f
}

// ParseChoice returns what somebody says about a device as it's stored, or false if it can't be that. A system is one of
// Systems. Who made it and the model can be anything that fits on a line, and stay as they were written. Only another
// spelling of a company that's known becomes the usual one.
func ParseChoice(fact, v string) (string, bool) {
	v = strings.TrimSpace(v)
	if strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", false
	}
	switch fact {
	case OS:
		return v, systems[v].name != ""
	case Virtual:
		return v, canBeVirtual(v)
	case ReverseProxy:
		return v, canBeProxy(v)
	case Maker:
		if v = fits(v); v != "" {
			v = makerTyped(v)
		}
		return v, v != ""
	case Model:
		v = tidy(fact, v)
		return v, v != ""
	}
	return "", false
}

// ofComputers are the systems of machines that people put on a dock, or whose network card is somebody else's.
var ofComputers = []string{"windows", "macos", "chrome-os", "debian", "ubuntu", "fedora", "red-hat", "centos"}

// belowOthers takes out what the device tells its switch over LLDP-MED wherever something that's certain says the same fact, however
// the rules are ordered. It returns what that was, by fact.
//
// Nobody signs it, and it can be somebody else's word: a laptop has the address of the dock that it's on, and the dock says who
// made the dock, with its own serial number. No serial number is better than that one. So all of it goes if the device has a
// computer's system, or if its own words or a person name another maker or model. Who its address is registered to is no such word,
// because companies buy each other.
func belowOthers(m matcher, all, rest []said, system *Fact) ([]said, map[string][]FactReason) {
	fromSwitch := func(x said) bool { return x.rule.If.MED != nil }
	told := map[string]string{}
	for _, x := range rest {
		if fromSwitch(x) {
			maps.Copy(told, x.says)
		}
	}
	if len(told) == 0 {
		return rest, nil
	}
	differs := func(fact, value string) bool {
		return told[fact] != "" && value != "" && !sameName(told[Maker], told[fact], value)
	}
	another := differs(Maker, m.Chosen[Maker]) || differs(Model, m.Chosen[Model])
	if system != nil {
		another = another || slices.ContainsFunc(append([]string{system.Value}, system.Several...), func(key string) bool {
			return slices.Contains(ofComputers, key) || within(key, "apple") && !strings.EqualFold(told[Maker], "Apple")
		})
	}
	certain := map[string]bool{}
	for _, x := range all {
		if fromSwitch(x) || x.rule.strength() < strengths["strong"] {
			continue
		}
		if x.rule.strength() >= strengths["certain"] {
			for fact, v := range x.says {
				certain[fact] = certain[fact] || v != ""
			}
		}
		if x.rule.sources != fromVendor {
			another = another || differs(Maker, x.says[Maker]) || differs(Model, x.says[Model]) || told[Maker] == "" && x.says[Maker] != ""
		}
	}
	lost := map[string][]FactReason{}
	var out []said
	for _, x := range rest {
		if fromSwitch(x) {
			x.says = maps.Clone(x.says)
			maps.DeleteFunc(x.says, func(fact, v string) bool {
				if gone := another || certain[fact]; gone {
					lost[fact] = append(lost[fact], FactReason{Rule: x.rule.ID, Says: v, Strength: x.rule.strength(), Because: x.because, Overruled: true})
					return true
				}
				return false
			})
			if len(x.says) == 0 {
				continue
			}
		}
		out = append(out, x)
	}
	return out, lost
}

// sameName is whether two makers or models are the same but for how they're written: "Example EX-411" and "EX 411", by Example.
func sameName(maker, a, b string) bool {
	plain := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, s)
	}
	a, b, maker = plain(a), plain(b), plain(maker)
	return a == b || maker != "" && a != "" && b != "" && strings.TrimPrefix(a, maker) == strings.TrimPrefix(b, maker)
}

// passedOn says that a clue came through a proxy, so it can be about another device.
func passedOn(x said) bool { return x.rule.If.Answer != nil && x.rule.If.Answer.Proxied }

// withoutCards leaves out who a hardware address is registered to if that isn't who made the device: something else
// says so, or two addresses are from two such makers.
func withoutCards(all []said, system *Fact, typ string, byNumber *Fact) []said {
	differs := func(a, b said) bool {
		return a.says[Maker] != "" && b.says[Maker] != "" && !strings.EqualFold(a.says[Maker], b.says[Maker]) ||
			a.says[Model] != "" && b.says[Model] != "" && !b.rule.Yields && !strings.EqualFold(a.says[Model], b.says[Model])
	}
	another := slices.ContainsFunc(all, func(x said) bool {
		return passedOn(x) && x.says[Maker] != "" && slices.ContainsFunc(all, func(y said) bool {
			return !passedOn(y) && y.rule.strength() >= enough && y.says[Maker] != "" && !strings.EqualFold(x.says[Maker], y.says[Maker])
		})
	})
	corroborated := func(maker string) bool {
		return byNumber != nil && strings.EqualFold(byNumber.Value, maker) || slices.ContainsFunc(all, func(y said) bool {
			return y.rule.sources&fromVendor == 0 && !passedOn(y) && y.rule.strength() >= enough && strings.EqualFold(y.says[Maker], maker)
		})
	}
	return slices.DeleteFunc(slices.Clone(all), func(x said) bool {
		switch {
		case !x.rule.Yields:
			return false
		case another && passedOn(x):
			return true // its model goes with who made it
		}
		runs := func(family string) bool { return system != nil && within(system.Value, family) }
		builtOnPC := runs("pfsense") || runs("opnsense") || runs("truenas") || runs("truenas-scale")
		switch {
		case x.rule.If.Company == "cards" && (typ == Unknown || typ == General || builtOnPC) && !corroborated(x.says[Maker]),
			x.rule.If.Company == "docks" && x.says[Maker] != "Apple" && runs("apple"),
			x.says[Maker] == "Apple" && runs("windows"): // with Apple's network card for USB
			return true
		}
		return slices.ContainsFunc(all, func(y said) bool { return y.rule.strength() >= enough && !passedOn(y) && differs(x, y) })
	})
}

// chipMakers are IANA Private Enterprise Numbers of makers of switch and network chips. A device with one of these in
// its sysObjectID often puts an internal board name in the ENTITY-MIB instead of what's written on the box.
var chipMakers = numbers{
	343,   // Intel Corporation
	1449,  // QUALCOMM Incorporated
	4413,  // Broadcom Limited
	6603,  // Vitesse Semiconductors
	9442,  // Atheros communications, Inc.
	20495, // Marvell Semiconductor Israel, Ltd
	26696, // Marvell Technology Inc
	27282, // Realtek Semiconductor corp.
}

// modelFromDescription reports whether a rule reads a model out of a free-text description instead of a model field of
// its own (or Apple's names). Those say "probably" at most until an independent sample passes the bar.
func modelFromDescription(r *Rule) bool {
	if r.Says == nil || r.Says.Model != "$"+Model {
		return false
	}
	c := &r.If
	in := func(all ...patterns) bool {
		for _, p := range all {
			if slices.Contains(p.names(), Model) {
				return true
			}
		}
		return false
	}
	return in(c.Name) ||
		c.SNMP != nil && in(c.SNMP.Description) ||
		c.LLDP != nil && in(c.LLDP.Description) ||
		c.DHCP != nil && in(c.DHCP.Class) ||
		c.MDNS != nil && in(c.MDNS.Name) ||
		c.UPnP != nil && in(c.UPnP.Type, c.UPnP.Server) ||
		c.Service != nil && in(c.Service.Product, c.Service.OS, c.Service.Title, c.Service.Server, c.Service.Cert, c.Service.Issuer, c.Service.Text)
}

// pick takes a fact from the best source. If the units of a stack differ, that's what it is, and nothing else is looked
// at: the rest only describes one of them. Otherwise a rule that's certain knows best, because it has the name that the
// maker sells a device by. Some have another one in the ENTITY-MIB.
func (m *matcher) pick(fact string, all []said, units []Unit, last *Fact, chipMaker bool) *Fact {
	var each []string
	parts := map[string][]string{}
	for _, u := range units {
		v := u.Model
		if fact == Firmware {
			v = u.Software
		}
		if v = tidy(fact, v); v != "" && !slices.Contains(each, v) {
			each = append(each, v)
		}
		if fact == Model && v != "" && u.Part != "" && !slices.Contains(parts[v], u.Part) {
			parts[v] = append(parts[v], u.Part)
		}
	}
	slices.Sort(each)
	unitSure := strengths["certain"]
	if fact == Model && chipMaker {
		unitSure = strengths["likely"]
	}
	made := func() *Fact {
		because := trail{}
		for _, v := range each {
			if len(parts[v]) > 0 {
				v += " (part number " + strings.Join(parts[v], ", ") + ")"
			}
			because.add("entity."+fact, v)
		}
		f := &Fact{Fact: fact, Confidence: unitSure, Probably: unitSure < Certainly, Clue: ClueUnits}
		if len(each) == 1 {
			f.Value = each[0]
		} else {
			f.Several = each
		}
		f.Reasons = []FactReason{{Says: strings.Join(each, ", "), Strength: f.Confidence, Because: because}}
		return f
	}
	if len(each) > 1 {
		return made()
	}
	var best *said
	var sure float64
	var reasons []FactReason
	for i := range all {
		x := &all[i]
		if x.says[fact] == "" || fact == Firmware && x.rule.If.LLDP != nil && m.preferPoll(x.from) {
			continue
		}
		strength := x.rule.strength()
		if fact == Model && (x.rule.Untried || modelFromDescription(x.rule)) {
			strength = min(strength, strengths["likely"])
		}
		reasons = append(reasons, FactReason{Rule: x.rule.ID, Says: x.says[fact], Strength: strength, Because: x.because})
		if strength > sure || fact == Firmware && strength == sure && best != nil && best.from.Clue == ClueSNMP && x.rule.If.LLDP != nil && x.from.At.After(best.from.At) {
			best, sure = x, strength
		}
	}
	clue := ""
	if best != nil {
		clue = best.from.Clue
	}
	// A dock's or network card's address alone only says "probably", unless something else speaks for the same maker.
	if fact == Maker && best != nil && sure >= enough && sure < Certainly {
		fromCard := func(x said) bool { return x.rule.If.Company == "docks" || x.rule.If.Company == "cards" }
		hasCard := slices.ContainsFunc(all, func(x said) bool { return fromCard(x) && strings.EqualFold(x.says[Maker], best.says[Maker]) })
		var other *said
		for i := range all {
			if y := &all[i]; y.rule.Group != "apple-tv-airplay" && y.rule.ID != "apple-tv-by-airplay-model" && y.rule.sources&fromVendor == 0 && !passedOn(*y) && y.rule.strength() >= enough && strings.EqualFold(y.says[Maker], best.says[Maker]) {
				if other == nil || y.rule.strength() > other.rule.strength() {
					other = y
				}
			}
		}
		byNumber := last != nil && strings.EqualFold(last.Value, best.says[Maker])
		if hasCard && (other != nil || byNumber) {
			sure = strengths["certain"]
			if fromCard(*best) {
				if other != nil {
					best, clue = other, other.from.Clue
				} else {
					clue = last.Clue
				}
			}
			if byNumber {
				reasons = append(reasons, last.Reasons...)
			}
		}
	}
	slices.SortStableFunc(reasons, func(a, b FactReason) int {
		return cmp.Or(cmp.Compare(b.Strength, a.Strength), cmp.Compare(a.Rule, b.Rule))
	})
	if best != nil && (sure >= unitSure || len(each) == 0) && sure >= enough {
		return &Fact{Fact: fact, Value: best.says[fact], Confidence: sure, Probably: sure < Certainly, Clue: clue, Rule: best.rule.ID, Reasons: reasons}
	}
	if len(each) == 1 {
		f := made()
		f.Reasons = append(f.Reasons, reasons...)
		return f
	}
	return last
}

// madeByNumber is who made a device by the number of a company in its sysObjectID, or else in the ID of its SNMP engine.
// That can be the maker of its chip or of its software, so only companies that make network gear count, and only if
// nothing else says who it was.
func madeByNumber(m matcher) *Fact {
	name, clue, because := MakerByNumber(m.SNMP.ObjectID), ClueSNMP, trail{}
	if name != "" {
		because.add("snmp.object_id", m.SNMP.ObjectID)
	} else if name, clue = madeByEngine(m, &because); name == "" {
		return nil
	}
	likely := strengths["likely"]
	return &Fact{Fact: Maker, Value: name, Confidence: likely, Probably: true, Clue: clue, Reasons: []FactReason{{Says: name, Strength: likely, Because: because}}}
}

// passesOn are the types of what passes on what others send. A port there can be another machine's.
var passesOn = []string{"broadband router", "firewall", "load balancer", "proxy server", "router"}

// PassesOn reports whether a type is one of what passes on what others send, so that a connection from there can be somebody else's.
func PassesOn(kind string) bool { return slices.Contains(passesOn, kind) }

// weighSystems finds the system, and says which of the rules count for it. First the families compete, and then what's in
// the one that won. So clues for a product don't compete with those for what it's built on, and if the names in a family
// contradict each other, it's the family.
//
// These don't count:
//
//   - what's older than a week, if something newer says otherwise. It says when to look again because of that.
//   - ports of what passes on what others send, unless they name a system that such devices have
//   - generic clues that yield, if the others settle on another family
//   - Windows on a game console, which asks for an address like it
func weighSystems(m matcher, all []said, typ string) (f *Fact, counts []bool, again time.Time) {
	counts = make([]bool, len(all))
	forwards := m.Gateway || slices.Contains(passesOn, typ)
	for i, x := range all {
		key := x.says[OS]
		if key != "" && x.rule.If.LLDP != nil && !m.PolledAt.IsZero() && x.from.At.After(m.PolledAt) && !m.Now.IsZero() && m.Now.Before(m.PolledAt.Add(recent)) {
			again = m.PolledAt.Add(recent)
		}
		counts[i] = key != "" && (!forwards || x.rule.sources != fromScan || slices.Contains(ofGear, key)) && (typ != "game console" || !within(key, "windows"))
	}
	apart := func(a, b said) bool { return !within(a.says[OS], b.says[OS]) && !within(b.says[OS], a.says[OS]) }
	old := make([]bool, len(all))
	for i, x := range all {
		for k, y := range all {
			if !counts[i] || !counts[k] || !apart(x, y) || y.rule.strength() < strengths["likely"] || m.Now.IsZero() || x.from.At.IsZero() || !y.from.At.After(x.from.At) {
				continue
			}
			if end := x.from.At.Add(recent); !end.After(m.Now) {
				old[i] = true
			} else if again.IsZero() || end.Before(again) {
				again = end
			}
		}
	}
	// If ports name different systems, the one of them that says more doesn't know better: those can be containers.
	mixed := ""
	for i, x := range all {
		if counts[i] && x.rule.Yields && x.mixed {
			mixed = x.says[OS]
		}
	}
	named := func(x said) string {
		if key := x.says[OS]; !x.rule.Yields || mixed == "" || !within(key, mixed) {
			return key
		}
		return mixed
	}
	votes := func(want func(i int) bool) (list []vote) {
		for i, x := range all {
			if counts[i] && want(i) {
				list = append(list, vote{named(x), x.rule.strength(), x.rule.sources, x.rule.Group})
			}
		}
		return list
	}
	for i := range all {
		counts[i] = counts[i] && !old[i]
	}
	if firm, _ := descend(votes(func(i int) bool { return !all[i].rule.Yields }), ""); firm != "" {
		for i, x := range all {
			if x.rule.Yields && !within(x.says[OS], firm) && !within(firm, x.says[OS]) {
				counts[i] = false
			}
		}
	}

	list := votes(func(int) bool { return true })
	key, sure := descend(list, "")
	var several []string
	for family, v := range supportBelow(list, "") {
		if v >= strengths["strong"]-1e-9 {
			k, _ := descend(list, family)
			several = append(several, cmp.Or(k, family))
		}
	}
	slices.Sort(several)
	switch {
	case len(several) > 1: // it says two things, and both for good reason
		f = &Fact{Fact: OS, Several: several, Confidence: strengths["likely"]}
	case key == "":
		return nil, counts, again
	default:
		several = nil
		f = &Fact{Fact: OS, Value: key, Confidence: math.Floor(sure*100+1e-9) / 100}
		f.Probably = f.Confidence < Certainly
	}
	is := func(k string) bool {
		return within(k, key) && key != "" || slices.ContainsFunc(several, func(s string) bool { return within(k, s) || within(s, k) })
	}
	var unitVersions []string
	for _, u := range m.Units {
		if v := fits(u.Software); v != "" && strings.ContainsAny(v, "0123456789") && !slices.Contains(unitVersions, v) {
			unitVersions = append(unitVersions, v)
		}
	}
	polled := m.polled()
	above := SystemsAbove(key)
	best := -1.0
	bestVer := -1.0
	var versionAt time.Time
	bestExplicit := false
	bestYielding := false
	bestConflict := false
	polledRelease := "" // of Windows, by its own description
	for i, x := range all {
		k := x.says[OS]
		if counts[i] {
			k = named(x)
		}
		if !counts[i] {
			if k != "" {
				f.Reasons = append(f.Reasons, FactReason{Rule: x.rule.ID, Says: k, Strength: x.rule.strength(), Because: x.because, Overruled: true})
			}
			continue
		}
		f.Reasons = append(f.Reasons, FactReason{Rule: x.rule.ID, Says: k, Strength: x.rule.strength(), Because: x.because, Overruled: !is(k) && !slices.Contains(above, k)})
		switch {
		case is(k):
			if x.rule.strength() > best || x.rule.strength() == best && polled && f.Clue == ClueNeighbor && x.rule.If.LLDP == nil {
				best, f.Rule, f.Clue = x.rule.strength(), x.rule.ID, x.from.Clue
			}
			if k == key && x.says[OS] == key && len(several) == 0 && len(unitVersions) <= 1 && (!x.rule.Yields || f.Probably) && (x.rule.If.LLDP == nil || !m.preferPoll(x.from)) {
				raw := x.says[version]
				switch {
				case k == "esxi" && raw != "":
					raw = x.says[Firmware] + "-build-" + raw
				case k == "comware" && raw != "" && x.says[Firmware] != "":
					raw = comwareVersion(x.says[Firmware], raw)
				case k == "exos" && raw != "":
					raw = exosRelease(x.says[Firmware], raw)
				case x.rule.Says.Version == "" && !IsFamily(k):
					// A rule that takes out both has the firmware without the patches, say. If only the version is
					// missing, because two neighbors heard different ones, the firmware can't stand in for it.
					raw = x.says[Firmware]
				}
				v := systemVersion(k, raw)
				if k == "windows" {
					v = x.windows()
				}
				if v != "" {
					f.Reasons[len(f.Reasons)-1].Version = v
					if k == "windows" && x.from.Clue == ClueSNMP {
						polledRelease = v
					}
					s := x.rule.strength()
					explicit := x.says[version] != ""
					switch {
					case s > bestVer:
						bestConflict = false
					case s < bestVer:
						continue
					case k == "windows" && vaguer(v, f.Version):
						continue
					case k == "windows" && vaguer(f.Version, v):
						if s == best {
							f.Rule, f.Clue = x.rule.ID, x.from.Clue
						}
					case x.rule.Yields && bestYielding && v != f.Version:
						bestConflict = true
						continue
					case !x.rule.Yields && !bestYielding && !versionAt.IsZero() && !x.from.At.IsZero() && !x.from.At.Equal(versionAt):
						// A shorter answer can still describe the same release. Keep its detail
						// in either rule order. Otherwise the newer answer wins.
						if lessPrecise(v, f.Version) || !lessPrecise(f.Version, v) && x.from.At.Before(versionAt) {
							continue
						}
						if s == best && v != f.Version {
							f.Rule, f.Clue = x.rule.ID, x.from.Clue
						}
					case !explicit || bestExplicit || bestConflict:
						continue
					}
					bestVer, bestExplicit, bestYielding = s, explicit, x.rule.Yields
					f.Version, versionAt = v, x.from.At
				}
			}
		case slices.Contains(above, k) && x.rule.If.LLDP != nil && m.preferPoll(x.from):
			// Once a device is polled, stale neighbor LLDP gives neither version nor "on".
		case slices.Contains(above, k) && systems[k].in == "" && (x.says[version] == "" || x.says[OS] != k):
			// "Debian on Linux" says nothing.
		case slices.Contains(above, k) && (f.On == "" || within(k, f.On) && k != f.On || f.OnVersion == "" && x.says[version] != "" && x.says[OS] == k && (!x.rule.Yields || f.Probably)):
			f.On = k
			if x.says[OS] == k && (!x.rule.Yields || f.Probably) {
				f.OnVersion = systemVersion(k, x.says[version])
			} else {
				f.OnVersion = ""
			}
		default:
			counts[i] = false
		}
	}
	if bestConflict {
		f.Version = ""
	}
	if key == "windows" {
		m.oneWindows(f, polledRelease)
	}
	if len(several) == 0 && f.Version == "" && !bestConflict && len(unitVersions) == 1 && !IsFamily(key) && polled && f.Clue == ClueSNMP {
		f.Version = unitVersion(key, unitVersions[0])
	}
	slices.SortStableFunc(f.Reasons, func(a, b FactReason) int {
		return cmp.Or(cmp.Compare(b.Strength, a.Strength), cmp.Compare(a.Rule, b.Rule))
	})
	return f, counts, again
}

// supportBelow returns how much there is for each system right below one, or for each family.
func supportBelow(votes []vote, above string) map[string]float64 {
	support := map[string]float64{}
	for k := range systems {
		if systems[k].in != above {
			continue
		}
		var mine []vote
		for _, v := range votes {
			if within(v.key, k) {
				v.key = k
				mine = append(mine, v)
			}
		}
		if s := weigh(mine)[k]; s > 0 {
			support[k] = s
		}
	}
	return support
}

// descend goes down from a system for as long as one of those below it is likely enough. It returns "" if not even the
// first is.
func descend(votes []vote, from string) (key string, sure float64) {
	sure = 1
	for {
		support := supportBelow(votes, cmp.Or(key, from))
		best := bestOf(support, func(string) bool { return true })
		if best == "" {
			return key, sure
		}
		likely := share(support, best)
		if likely < enough {
			return key, sure
		}
		key, sure = best, min(sure, likely)
	}
}

// version is what a rule can say about a system besides its name. It isn't a fact of its own.
const version = "version"

// Some say their version in several fields. These are for putting it together: "$major.$minor-$build".
const (
	release = "release" // 4.9.8
	major   = "major"
	minor   = "minor"
	build   = "build"
)

const maxValue = 64

// tidy returns a value as it's stored, or nothing if it can't be one: a version has a digit and no spaces.
func tidy(fact, v string) string {
	v = fits(v)
	digit := strings.ContainsAny(v, "0123456789")
	switch {
	case v == "":
		return ""
	case fact == OS:
		return systemCalled(v)
	case fact == Maker:
		return makerCalled(v)
	case (fact == Firmware || fact == version || fact == release) && (!digit || strings.Contains(v, " ")):
		return ""
	case (fact == major || fact == minor || fact == build) && strings.Trim(v, "0123456789") != "":
		return ""
	}
	return v
}

// fits returns a value without needless spaces, or nothing if it's too long or has neither letters nor digits.
func fits(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, v)
	v = strings.Join(strings.Fields(v), " ")
	if len(v) > maxValue || !strings.ContainsAny(strings.ToLower(v), "0123456789abcdefghijklmnopqrstuvwxyz") {
		return ""
	}
	return v
}

// says is what a rule says about a device besides its type. $name stands for a part that a pattern takes out.
type says struct {
	Maker    string `yaml:"maker"`
	Model    string `yaml:"model"`
	Firmware string `yaml:"firmware"`
	Serial   string `yaml:"serial"`
	Asset    string `yaml:"asset"`
	OS       string `yaml:"os"`
	// Version is the system's. One that another is built on has its own: "on Linux 3.9.8".
	Version string `yaml:"version"`
	// Virtual is what it runs on, if it's a virtual machine: a key of Hypervisors, OtherHypervisor or NotVirtual.
	Virtual string `yaml:"virtual"`
}

func (s *says) all() map[string]string {
	return map[string]string{Maker: s.Maker, Model: s.Model, Firmware: s.Firmware, Serial: s.Serial, Asset: s.Asset, OS: s.OS, version: s.Version, Virtual: s.Virtual}
}

func (s *says) check(names []string) error {
	some := false
	var used []string
	for _, v := range s.all() {
		some = some || v != ""
		for _, m := range putIn.FindAllStringSubmatch(v, -1) {
			if !slices.Contains(names, m[1]) {
				return fmt.Errorf("no pattern has a part called %q", m[1])
			}
			used = append(used, m[1])
		}
	}
	switch {
	case !some:
		return errors.New("it says nothing")
	case s.OS != "" && s.OS != "$"+OS && systems[s.OS].name == "":
		return fmt.Errorf("there's no system %q", s.OS)
	case s.Virtual != "" && s.Virtual != "$"+Virtual && !canBeVirtual(s.Virtual):
		return fmt.Errorf("there's no hypervisor %q", s.Virtual)
	case s.OS == "" && s.Version != "":
		return errors.New("a version without a system")
	}
	for _, n := range names {
		if !slices.Contains(used, n) {
			return fmt.Errorf("nothing is done with the part %q", n)
		}
	}
	return nil
}

// putIn is where a part goes in what a rule says. There can be several: "$major.$minor-$build".
var putIn = regexp.MustCompile(`\$([a-z]*)`)

// fill puts in what the patterns took out. If one part is missing, the whole isn't said.
func (s *says) fill(parts map[string]string) map[string]string {
	out := map[string]string{}
	for fact, v := range s.all() {
		whole := true
		v = putIn.ReplaceAllStringFunc(v, func(at string) string {
			part := parts[at[1:]]
			whole = whole && part != ""
			return part
		})
		if whole && v != "" {
			out[fact] = v
		}
	}
	if out[OS] == "" {
		delete(out, version)
	}
	return out
}
