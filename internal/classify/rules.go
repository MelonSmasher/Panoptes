package classify

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/melonsmasher/panoptes/internal/oui"
)

// Version says which rules a decision came from. Raise it with every change to the rules or to how
// they're weighed: all devices are then looked at again.
const Version = 50

//go:embed rules/*.yaml
var ruleFiles embed.FS

// Default returns the rules that come with Panoptes.
var Default = sync.OnceValue(func() *Set {
	s, err := Load(ruleFiles, "rules")
	if err != nil {
		panic(err) // the tests load them too
	}
	return s
})

// Set is a set of rules.
type Set struct {
	rules []Rule
	keys  map[string]bool // of the TXT records that they look at
}

// Rules returns them, in the order of their files.
func (s *Set) Rules() []Rule { return slices.Clone(s.rules) }

// FromAnswer reports whether a rule goes by what a device has answered to a question of its own.
func (s *Set) FromAnswer(id string) bool {
	return slices.ContainsFunc(s.rules, func(r Rule) bool { return r.ID == id && r.If.Answer != nil })
}

// AsksFor reports whether a rule looks at this key of TXT records, in lower case. Nobody has to keep
// the others.
func (s *Set) AsksFor(key string) bool { return s.keys[key] }

// Rule says what a device is, or what it runs and who made it, if something about it fits.
type Rule struct {
	ID string `yaml:"id"`
	// A rule has either Type or Says. How strong it is and what's an exception can differ between the two.
	Type string `yaml:"type"`
	Says *says  `yaml:"says"`
	// Strength is certain, strong, likely or hint.
	Strength string `yaml:"strength"`
	// Over are types that the device isn't, whatever other rules say.
	Over list `yaml:"over"`
	// Yields says that the rule only counts if the others don't settle what the device is, or only that it's a computer.
	// One that says a system yields to what others say about it, and so does one that says who made a device: then
	// that's who made its network card.
	Yields bool `yaml:"yields"`
	// Group is for rules that mix up the same things, though they look at different ones. Of a group, the strongest counts.
	Group string `yaml:"group"`
	// Untried says that its model hasn't been compared yet with what enough real devices of that maker are. People hear
	// "probably" then. The rest that it says isn't affected.
	Untried bool `yaml:"untried"`
	// Why says why the rule is right, for whoever wonders.
	Why    string     `yaml:"why"`
	If     Condition  `yaml:"if"`
	Unless *Condition `yaml:"unless"`
	// Yes and No are examples: devices that the rule fits, and ones that it could but mustn't.
	Yes []Example `yaml:"yes"`
	No  []Example `yaml:"no"`

	sources source
	takes   bool // its patterns take something out
}

var strengths = map[string]float64{"certain": 0.95, "strong": 0.85, "likely": 0.7, "hint": 0.35}

func (r *Rule) strength() float64 { return strengths[r.Strength] }

// source is what a rule looks at.
type source uint

const (
	fromVendor source = 1 << iota
	fromName
	fromDHCP
	fromMDNS
	fromUPnP
	fromScan
	fromNeighbor
	fromSNMP
)

// Condition fits if everything in it does. In a list, one is enough.
type Condition struct {
	Vendor     vendors   `yaml:"vendor"`
	Company    string    `yaml:"company"` // one of the marks in companies.yaml. $maker is what people call it.
	Makes      string    `yaml:"makes"`   // the type that companies.yaml has for the company
	Guest      list      `yaml:"guest"`   // its address is one that one of these hypervisors gives to its guests, or any with "*". $virtual is which.
	Name       patterns  `yaml:"name"`
	Randomized *bool     `yaml:"randomized"`
	DHCP       *onDHCP   `yaml:"dhcp"`
	DHCPv6     *onDHCPv6 `yaml:"dhcpv6"`
	MDNS       *onMDNS   `yaml:"mdns"`
	UPnP       *onUPnP   `yaml:"upnp"`
	Service    *onScan   `yaml:"service"`
	Ports      ports     `yaml:"ports"`     // all of them are open
	Announces  list      `yaml:"announces"` // over mDNS, all of them
	LLDP       *onLLDP   `yaml:"lldp"`
	MED        *onMED    `yaml:"med"`
	Answer     *onAnswer `yaml:"answer"`
	SNMP       *onSNMP   `yaml:"snmp"`
	AnswersAs  list      `yaml:"answers_as"` // printer, ups or storage: what a device that's read by itself has values for
	Does       list      `yaml:"does"`       // forwards, routes, radios, ports, gateway: all of them
}

// does are what a polled device can do or have, and what an eye says of its gateway, with the names that rules and
// examples use.
var does = map[string]func(Evidence) bool{
	"forwards": func(e Evidence) bool { return e.Forwards },
	"routes":   func(e Evidence) bool { return e.Routes },
	"radios":   func(e Evidence) bool { return e.Radios },
	"ports":    func(e Evidence) bool { return e.Ports },
	"gateway":  func(e Evidence) bool { return e.Gateway },
}

type onDHCP struct {
	Class   patterns `yaml:"class"`
	Options list     `yaml:"options"` // the whole list
}

type onDHCPv6 struct {
	Enterprise list     `yaml:"enterprise"`
	Class      patterns `yaml:"class"`
	Options    list     `yaml:"options"` // the whole list
}

type onMDNS struct {
	Service list                `yaml:"service"`
	Name    patterns            `yaml:"name"`
	Text    map[string]patterns `yaml:"text"`
}

type onUPnP struct {
	Type         patterns `yaml:"type"`
	Server       patterns `yaml:"server"`
	Manufacturer patterns `yaml:"manufacturer"`
	Model        patterns `yaml:"model"`
}

type onScan struct {
	Port       ports    `yaml:"port"`
	Protocol   list     `yaml:"protocol"`
	Product    patterns `yaml:"product"`
	OS         patterns `yaml:"os"`
	App        list     `yaml:"app"`
	Version    patterns `yaml:"version"`
	Title      patterns `yaml:"title"`
	Server     patterns `yaml:"server"`
	Cert       patterns `yaml:"cert"`
	Issuer     patterns `yaml:"issuer"`
	Text       patterns `yaml:"text"`
	Hassh      list     `yaml:"hassh"`
	KeyType    list     `yaml:"key_type"`
	Kex        list     `yaml:"kex"`
	HostKeys   list     `yaml:"host_keys"`
	Ciphers    list     `yaml:"ciphers"`
	MACs       list     `yaml:"macs"`
	SMBVersion list     `yaml:"smb_version"`
	SMBSigning list     `yaml:"smb_signing"`
}

type onAnswer struct {
	Rule     list     `yaml:"rule"` // the question
	Version  patterns `yaml:"version"`
	Maker    patterns `yaml:"maker"`
	Model    patterns `yaml:"model"`
	Firmware patterns `yaml:"firmware"`
	Proxied  bool     `yaml:"proxied"` // it fits only those that were, or only those that weren't
}

type onLLDP struct {
	Capability  list     `yaml:"capability"`
	Description patterns `yaml:"description"`
}

type onMED struct {
	Class    list     `yaml:"class"`
	Maker    patterns `yaml:"maker"`
	Model    patterns `yaml:"model"`
	Firmware patterns `yaml:"firmware"`
	Serial   patterns `yaml:"serial"`
	Asset    patterns `yaml:"asset"`
}

type onSNMP struct {
	Under       list     `yaml:"under"` // sysObjectID is this, or below it
	Description patterns `yaml:"description"`
	Interface   patterns `yaml:"interface"` // what it calls one of its interfaces
	Model       patterns `yaml:"model"`     // of what it's made of, by the ENTITY-MIB
	Software    patterns `yaml:"software"`  // and what that runs
}

// names are those of all parts that the condition takes out.
func (c *Condition) names() (list []string) {
	add := func(all ...patterns) {
		for _, p := range all {
			list = append(list, p.names()...)
		}
	}
	if c.Company != "" {
		list = append(list, Maker)
	}
	if len(c.Guest) > 0 {
		list = append(list, Virtual)
	}
	add(c.Name)
	if d := c.DHCP; d != nil {
		add(d.Class)
	}
	if d := c.DHCPv6; d != nil {
		add(d.Class)
	}
	if d := c.MDNS; d != nil {
		add(d.Name)
		for _, p := range d.Text {
			add(p)
		}
	}
	if d := c.UPnP; d != nil {
		add(d.Type, d.Server, d.Manufacturer, d.Model)
	}
	if d := c.Service; d != nil {
		add(d.Product, d.OS, d.Version, d.Title, d.Server, d.Cert, d.Issuer, d.Text)
	}
	if d := c.LLDP; d != nil {
		add(d.Description)
	}
	if d := c.MED; d != nil {
		add(d.Maker, d.Model, d.Firmware, d.Serial, d.Asset)
	}
	if d := c.Answer; d != nil {
		add(d.Version, d.Maker, d.Model, d.Firmware)
	}
	if d := c.SNMP; d != nil {
		add(d.Description, d.Interface, d.Model, d.Software)
	}
	slices.Sort(list)
	return slices.Compact(list)
}

func (c *Condition) sources() (s source) {
	for _, x := range []struct {
		used bool
		from source
	}{
		{len(c.Vendor) > 0 || c.Company != "" || c.Makes != "" || len(c.Guest) > 0, fromVendor}, {len(c.Name) > 0, fromName}, {c.DHCP != nil || c.DHCPv6 != nil, fromDHCP}, {c.MDNS != nil || len(c.Announces) > 0, fromMDNS}, {c.UPnP != nil, fromUPnP},
		{c.Service != nil || len(c.Ports) > 0 || c.Answer != nil, fromScan}, {c.LLDP != nil || c.MED != nil, fromNeighbor}, {c.SNMP != nil || len(c.Does) > 0 || len(c.AnswersAs) > 0, fromSNMP},
		{c.Randomized != nil, fromVendor},
	} {
		if x.used {
			s |= x.from
		}
	}
	return s
}

// list is one string, or several.
type list []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (l *list) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = list{n.Value}
		return nil
	}
	return n.Decode((*[]string)(l))
}

// noGuests says that something in the list has none: only a hypervisor does, and "*" is any.
func (l list) noGuests() bool {
	return slices.ContainsFunc(l, func(g string) bool { return g != "*" && (!canBeVirtual(g) || g == NotVirtual) })
}

func (l list) has(s string) bool {
	return slices.ContainsFunc(l, func(x string) bool { return strings.EqualFold(x, s) })
}

// port is a number, for TCP, or something like udp/161.
type port struct {
	udp    bool
	number int
}

func (p port) String() string {
	if p.udp {
		return fmt.Sprintf("udp/%d", p.number)
	}
	return fmt.Sprint(p.number)
}

type ports []port

// UnmarshalYAML implements yaml.Unmarshaler.
func (p *ports) UnmarshalYAML(n *yaml.Node) error {
	var l list
	if err := n.Decode(&l); err != nil {
		return err
	}
	for _, s := range l {
		number, udp := strings.CutPrefix(s, "udp/")
		x := port{udp: udp}
		if _, err := fmt.Sscanf(number+"\n", "%d\n", &x.number); err != nil || x.number < 1 || x.number > 65535 {
			return fmt.Errorf("line %d: %q is no port", n.Line, s)
		}
		*p = append(*p, x)
	}
	return nil
}

// pattern finds words in a text, in any case. A * stands for any letters and digits.
//
// {name:…} is a part that the rule takes out of the text. In there, a * stands for everything up to what comes after
// the part, or to the end of the line.
type pattern struct {
	*regexp.Regexp
	literal string // in lower case, and somewhere in every text that it fits
	written string // in the rule
}

// ignored is the name of a part that nobody needs.
const ignored = "_"

// MatchString reports whether a text fits. Looking for the literal first is many times faster.
func (p pattern) MatchString(s string) bool {
	if !strings.Contains(strings.ToLower(s), p.literal) || !p.Regexp.MatchString(s) {
		return false
	}
	_, ok := p.parts(s)
	return ok
}

// parts returns what it takes out of a text that it fits. If one of them can't be what it's called, such as a version
// without any digit, the text doesn't have the form that the pattern is for.
func (p pattern) parts(s string) (map[string]string, bool) {
	if p.NumSubexp() == 0 {
		return nil, true
	}
	found := p.FindStringSubmatch(s)
	if found == nil {
		return nil, false
	}
	out := map[string]string{}
	for i, name := range p.SubexpNames() {
		if name == "" {
			continue
		}
		if out[name] = tidy(name, found[i]); out[name] == "" {
			return nil, false
		}
		if name == Model {
			out[name] = modelCalled(out[name])
		}
	}
	return out, true
}

type patterns []pattern

// UnmarshalYAML implements yaml.Unmarshaler.
func (p *patterns) UnmarshalYAML(n *yaml.Node) error {
	var l list
	if err := n.Decode(&l); err != nil {
		return err
	}
	for _, s := range l {
		if strings.Trim(s, "* ") == "" {
			return fmt.Errorf("line %d: the pattern %q fits everything", n.Line, s)
		}
		x, err := parsePattern(s)
		if err != nil {
			return fmt.Errorf("line %d: %w", n.Line, err)
		}
		*p = append(*p, x)
	}
	return nil
}

// names are those of the parts that they take out.
func (p patterns) names() (list []string) {
	for _, x := range p {
		for _, n := range x.SubexpNames() {
			if n != "" && !slices.Contains(list, n) {
				list = append(list, n)
			}
		}
	}
	return list
}

// vendor is the name of a company in a rule: words to look for, like any other text. But a device's vendor comes in the
// short form that oui.Clean makes of the registered name: "Dell", and not "Dell Inc.". So a rule that has the full name
// also fits the short form of it, and nothing longer: "Dell Inc" doesn't fit "Dell EMC".
type vendor struct {
	words   pattern
	written string // in the rule
}

func (v vendor) fits(name string) bool {
	return v.words.MatchString(name) || strings.EqualFold(oui.Clean(v.written), name)
}

type vendors []vendor

// UnmarshalYAML implements yaml.Unmarshaler.
func (v *vendors) UnmarshalYAML(n *yaml.Node) error {
	var words patterns
	var written list
	if err := errors.Join(words.UnmarshalYAML(n), n.Decode(&written)); err != nil {
		return err
	}
	for i, s := range written {
		*v = append(*v, vendor{words[i], s})
	}
	return nil
}

func (v vendors) fit(name string) bool {
	return name != "" && slices.ContainsFunc(v, func(x vendor) bool { return x.fits(name) })
}

// compile is for patterns that are in the code.
func compile(s string) pattern {
	p, err := parsePattern(s)
	if err != nil {
		panic(err)
	}
	return p
}

var takenPart = regexp.MustCompile(`\{([a-z]+|_):([^{}]+)\}`)

func parsePattern(s string) (pattern, error) {
	var b strings.Builder
	longest := ""
	write := func(text, star string) {
		for i, part := range strings.Split(text, "*") {
			if i > 0 {
				b.WriteString(star)
			}
			b.WriteString(regexp.QuoteMeta(part))
			if len(part) > len(longest) {
				longest = strings.ToLower(part)
			}
		}
	}
	parts := takenPart.FindAllStringSubmatchIndex(s, -1)
	b.WriteString("(?i)")
	switch bare := takenPart.ReplaceAllString(s, "$2"); {
	case strings.ContainsAny(bare, "{}"):
		return pattern{}, fmt.Errorf("the pattern %q has a brace that isn't part of {name:…}", s)
	case isWord(bare[0]):
		b.WriteString(`(?:^|[^0-9A-Za-z])`)
	case s[0] == '{' && bare[0] == '*':
		b.WriteString(`(?:^|[\r\n])`)
	}
	at := 0
	for _, x := range parts {
		write(s[at:x[0]], `[0-9A-Za-z]*`)
		name, inner := s[x[2]:x[3]], s[x[4]:x[5]]
		switch {
		case name == ignored:
			b.WriteString("(?:")
		case !slices.Contains([]string{Maker, Model, Firmware, Serial, Asset, OS, version, release, major, minor, build}, name):
			return pattern{}, fmt.Errorf("the pattern %q has a part %q, which nothing is called", s, name)
		case strings.Contains(b.String(), "(?P<"+name+">"):
			return pattern{}, fmt.Errorf("the pattern %q has two parts %q", s, name)
		default:
			b.WriteString("(?P<" + name + ">")
		}
		if inner == "*" {
			b.WriteString(`[^\r\n]+?`)
		} else {
			write(inner, `[^\r\n]*?`)
		}
		b.WriteString(")")
		at = x[1]
	}
	write(s[at:], `[0-9A-Za-z]*`)
	switch {
	case isWord(s[len(s)-1]), strings.HasSuffix(s, "}") && isWord(s[len(s)-2]):
		b.WriteString(`(?:$|[^0-9A-Za-z])`)
	case strings.HasSuffix(s, "}"):
		b.WriteString(`[ \t]*(?:$|[\r\n])`)
	}
	re, err := regexp.Compile(b.String())
	if err != nil {
		return pattern{}, fmt.Errorf("the pattern %q: %w", s, err)
	}
	return pattern{re, longest, s}, nil
}

func isWord(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// parts returns what the first pattern that fits takes out of a text.
func (p patterns) parts(s string) map[string]string {
	for _, x := range p {
		if x.MatchString(s) {
			parts, _ := x.parts(s)
			return parts
		}
	}
	return nil
}

func (p patterns) fit(s string) bool {
	return s != "" && slices.ContainsFunc(p, func(x pattern) bool { return x.MatchString(s) })
}

// Load reads the rules in a directory.
func Load(files fs.FS, dir string) (*Set, error) {
	names, err := fs.Glob(files, path.Join(dir, "*.yaml"))
	if err != nil {
		return nil, fmt.Errorf("classify: %w", err)
	}
	s := &Set{keys: map[string]bool{}}
	seen := map[string]bool{}
	for _, name := range names {
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			return nil, fmt.Errorf("classify: %w", err)
		}
		var rules []Rule
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&rules); err != nil && !errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("classify: %s: %w", name, err)
		}
		for _, r := range rules {
			if err := r.check(); err != nil {
				return nil, fmt.Errorf("classify: %s: rule %q: %w", name, r.ID, err)
			}
			if seen[r.ID] {
				return nil, fmt.Errorf("classify: %s: there are two rules %q", name, r.ID)
			}
			seen[r.ID] = true
			for _, c := range []*Condition{&r.If, r.Unless} {
				if c != nil && c.MDNS != nil {
					for k := range c.MDNS.Text {
						s.keys[k] = true
					}
				}
			}
			r.sources, r.takes = r.If.sources(), len(r.If.names()) > 0
			s.rules = append(s.rules, r)
		}
	}
	return s, nil
}

var ruleID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func (r *Rule) check() error {
	if !ruleID.MatchString(r.ID) {
		return errors.New("an ID has lower-case letters, digits and dashes")
	}
	names := r.If.names()
	switch {
	case r.Says == nil && r.Type == "", r.Says != nil && r.Type != "":
		return errors.New("it takes either a type or says")
	case r.Says != nil && len(r.Over) > 0:
		return errors.New("only a rule with a type can have over")
	case r.Says == nil && len(names) > 0, r.Unless != nil && slices.ContainsFunc(r.Unless.names(), func(n string) bool { return n != Virtual || len(r.Unless.Guest) == 0 }):
		return errors.New("a part is taken out that nobody needs")
	case r.Untried && (r.Says == nil || r.Says.Model == ""):
		return errors.New("only a model can be untried")
	case r.Says != nil:
		if err := r.Says.check(names); err != nil {
			return err
		}
	}
	for _, t := range append([]string{r.Type}, r.Over...) {
		if types[t] == "" && r.Says == nil {
			return fmt.Errorf("there's no type %q", t)
		}
	}
	switch {
	case strengths[r.Strength] == 0:
		return fmt.Errorf("there's no strength %q", r.Strength)
	case slices.Contains(r.Over, r.Type):
		return errors.New("it overrules itself")
	case r.If.Guest.noGuests() || r.Unless != nil && r.Unless.Guest.noGuests():
		return errors.New("nothing like that has guests")
	case r.If.sources() == 0:
		return errors.New("it has no condition")
	case r.Unless != nil && r.Unless.sources() == 0:
		return errors.New("its exception has no condition")
	case r.Why == "":
		return errors.New("it doesn't say why")
	case r.Group != "" && !ruleID.MatchString(r.Group):
		return errors.New("a group has lower-case letters, digits and dashes")
	case len(r.Yes) == 0:
		return errors.New("it has no example")
	}
	for _, c := range []*Condition{&r.If, r.Unless} {
		if c == nil {
			continue
		}
		for _, d := range c.Does {
			if does[d] == nil {
				return fmt.Errorf("nothing %q", d)
			}
		}
		if c.MDNS != nil {
			for k := range c.MDNS.Text {
				if k != strings.ToLower(k) {
					return fmt.Errorf("the TXT key %q isn't in lower case", k)
				}
			}
		}
	}
	return nil
}
