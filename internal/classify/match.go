package classify

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// matcher has the evidence, cut to a size that's safe to go through with every rule.
type matcher struct{ Evidence }

func cut(s string) string {
	if len(s) > maxText {
		s = s[:maxText]
	}
	return strings.ToValidUTF8(s, "")
}

func first[T any](l []T) []T { return slices.Clone(l[:min(len(l), maxItems)]) }

// polled reports whether the device answered SNMP itself.
func (e Evidence) polled() bool {
	return e.SNMP != (SNMP{}) || len(e.Units) > 0 || !e.PolledAt.IsZero()
}

// preferPoll is decided for each description. A new observation of one description
// cannot make an older one on another switch current again.
func (e Evidence) preferPoll(over Origin) bool {
	return e.polled() && (e.PolledAt.IsZero() || e.Now.Before(e.PolledAt.Add(recent)) || !over.At.After(e.PolledAt))
}

// newMatcher cuts the evidence. keys are those of TXT records that a rule asks for.
//
// If there's too much, what says the most about a device in the fewest bytes goes first, and the
// banners go last. The order is always the same, so that the same evidence is always cut the same way.
func newMatcher(e Evidence, keys map[string]bool) matcher {
	if e.polled() {
		e.MED = nil // it's asked itself, and that's worth more than what it calls out to its switch
	}
	e.Vendors, e.Names = first(e.Vendors), first(e.Names)
	e.DHCP, e.DHCPv6, e.MDNS, e.UPnP, e.Services, e.Neighbors = first(e.DHCP), first(e.DHCPv6), first(e.MDNS), first(e.UPnP), first(e.Services), first(e.Neighbors)
	e.Units, e.Answers, e.MED = first(e.Units), first(e.Answers), first(e.MED)
	e.Guests, e.Interfaces = first(e.Guests), first(e.Interfaces)
	left := maxTotal
	take := func(texts ...*string) {
		for _, s := range texts {
			if *s = cut(*s); len(*s) > left {
				*s = ""
			}
			left -= len(*s)
		}
	}
	take(&e.Given, &e.SNMP.Name, &e.SNMP.Description, &e.SNMP.ObjectID)
	if e.Directory != nil {
		d := *e.Directory
		take(&d.System)
		e.Directory = &d
	}
	for i := range e.DHCP {
		take(&e.DHCP[i].Class, &e.DHCP[i].Options)
	}
	for i := range e.DHCPv6 {
		take(&e.DHCPv6[i].Enterprise, &e.DHCPv6[i].Class, &e.DHCPv6[i].Options)
	}
	for i := range e.Units {
		take(&e.Units[i].Model, &e.Units[i].Software)
	}
	for i := range e.Vendors {
		take(&e.Vendors[i])
	}
	for i := range e.Interfaces {
		take(&e.Interfaces[i])
	}
	for i := range e.Neighbors {
		n := &e.Neighbors[i]
		n.Clue = ClueNeighbor
		n.Capabilities = first(n.Capabilities)
		take(&n.Name, &n.Description)
	}
	for i := range e.MED {
		take(&e.MED[i].Maker, &e.MED[i].Model, &e.MED[i].Firmware, &e.MED[i].Serial, &e.MED[i].Asset)
	}
	for i := range e.MDNS {
		take(&e.MDNS[i].Service, &e.MDNS[i].Name)
	}
	for i := range e.MDNS {
		text := map[string]string{}
		for _, k := range slices.Sorted(maps.Keys(e.MDNS[i].Text)) {
			if !keys[k] { // no rule asks for it
				continue
			}
			if v := cut(e.MDNS[i].Text[k]); len(v) <= left {
				text[k] = v
				left -= len(v)
			}
		}
		e.MDNS[i].Text = text
	}
	for i := range e.UPnP {
		u := &e.UPnP[i]
		take(&u.Type, &u.Server, &u.Manufacturer, &u.Model)
	}
	for i := range e.Answers {
		take(&e.Answers[i].Rule, &e.Answers[i].Maker, &e.Answers[i].Model, &e.Answers[i].Firmware)
	}
	for i := range e.Names {
		take(&e.Names[i])
	}
	if e.Given != "" {
		e.Names = append(e.Names, e.Given)
	}
	for i := range e.Services {
		s := &e.Services[i]
		take(&s.Protocol, &s.Product, &s.OS, &s.App, &s.Version, &s.Title, &s.Server, &s.Cert, &s.Issuer, &s.Hassh, &s.KeyType, &s.SMBSigning)
	}
	for i := range e.Services {
		take(&e.Services[i].Text)
	}
	// Somebody can offer any number of algorithms, and those mustn't take the place of what others say.
	for i := range e.Services {
		s := &e.Services[i]
		for _, list := range []*[]string{&s.SMBVersions, &s.Kex, &s.HostKeys, &s.Ciphers, &s.MACs} {
			*list = first(*list)
			for k := range *list {
				take(&(*list)[k])
			}
		}
	}
	return matcher{e}
}

// withoutBehind returns the evidence without what's said of something behind a port.
func (m matcher) withoutBehind() (matcher, bool) {
	if !slices.ContainsFunc(m.Services, func(s Service) bool { return s.Behind }) {
		return m, false
	}
	m.Services = slices.Clone(m.Services)
	for i, s := range m.Services {
		if s.Behind {
			m.Services[i] = Service{Port: s.Port, UDP: s.UDP, Protocol: s.Protocol, Cert: s.Cert, Issuer: s.Issuer, Behind: true, Origin: s.Origin}
		}
	}
	return m, true
}

// trail is the evidence that a rule fitted.
type trail []string

// maxShown is how much of a text goes into a reason.
const maxShown = 100

func (t *trail) add(what, value string) {
	if len(value) > maxShown {
		n := maxShown
		for !utf8.RuneStart(value[n]) {
			n--
		}
		value = value[:n] + "…"
	}
	*t = append(*t, fmt.Sprintf("%s %q", what, value))
}

// matches says whether the rule fits, by what evidence, and what its patterns take out of that.
func (r *Rule) matches(m matcher) ([]string, *taken, bool) {
	x := &taken{all: r.Says != nil, wanted: r.takes, parts: map[string]string{}}
	t, ok := r.If.fits(m, x)
	if !ok {
		return nil, nil, false
	}
	if r.Unless != nil {
		if _, not := r.Unless.fits(m, &taken{}); not {
			return nil, nil, false
		}
	}
	for name := range x.torn {
		delete(x.parts, name)
	}
	return t, x, true
}

// taken is what the patterns took out. A name that got two different values has none: nobody knows which is right. Two
// systems are what they have in common.
type taken struct {
	all    bool // look at everything that fits, for the parts and for the newest
	wanted bool
	parts  map[string]string
	torn   map[string]bool
	mixed  bool // it named systems of which none is the other's
	from   Origin
	placed bool // from is known
}

func (x *taken) add(parts map[string]string) {
	for name, v := range parts {
		if old, ok := x.parts[name]; ok && old != v {
			both := ""
			if name == OS {
				both = common(old, v)
				x.mixed = x.mixed || both != old && both != v
			}
			if both == "" {
				if x.torn == nil {
					x.torn = map[string]bool{}
				}
				x.torn[name] = true
			} else {
				v = both
			}
		}
		x.parts[name] = v
	}
}

// comes takes in where one of the conditions was fulfilled. All of them have to be, so the oldest says how old it all is.
func (x *taken) comes(from Origin) {
	if !x.placed || from.At.Before(x.from.At) {
		x.from, x.placed = from, true
	}
}

// check is one text that has to fit.
type check struct {
	what, value string
	wanted      bool // there's something that it has to fit
	fits        bool
	by          taker
}

// taker takes parts out of a text that fits.
type taker interface {
	parts(text string) map[string]string
}

func words(what string, p patterns, value string) check {
	return check{what, value, len(p) > 0, p.fit(value), p}
}

func exactly(what string, l list, value string) check {
	return check{what, value, len(l) > 0, l.has(value), nil}
}

// one looks for an item that everything fits. If the rule takes something out, it does so from all of them.
func one[T any](t *trail, x *taken, items []T, checks func(T) []check) bool {
	found, took := false, false
	var newest Origin
	for _, item := range items {
		all := checks(item)
		if slices.ContainsFunc(all, func(c check) bool { return c.wanted && !c.fits }) {
			continue
		}
		hasParts := false
		for _, c := range all {
			if !c.wanted {
				continue
			}
			if !found {
				t.add(c.what, c.value)
			}
			if x.wanted && c.by != nil {
				parts := c.by.parts(c.value)
				hasParts = hasParts || len(parts) != 0
				x.add(parts)
			}
		}
		// A newer description that merely names the system cannot refresh an older version.
		if from, ok := any(item).(interface{ origin() Origin }); ok {
			if hasParts && !took {
				newest, took = from.origin(), true
			} else if hasParts == took && (!found || from.origin().At.After(newest.At)) {
				newest = from.origin()
			}
		}
		found = true
		if !x.all {
			break
		}
	}
	if found && newest != (Origin{}) {
		x.comes(newest)
	}
	return found
}

func (c *Condition) fits(m matcher, x *taken) (trail, bool) {
	t := trail{}
	if len(c.Vendor) > 0 && !one(&t, x, m.Vendors, func(v string) []check { return []check{{"vendor", v, true, c.Vendor.fit(v), nil}} }) {
		return nil, false
	}
	if c.Company != "" && !one(&t, x, m.Vendors, func(v string) []check {
		return []check{{"vendor", v, true, knownCompanies().of(v).mark == c.Company, companyNamed{}}}
	}) {
		return nil, false
	}
	if c.Makes != "" && !one(&t, x, m.Vendors, func(v string) []check {
		return []check{{"vendor", v, true, knownCompanies().of(v).is == c.Makes, nil}}
	}) {
		return nil, false
	}
	// Addresses of two hypervisors contradict each other, also for a rule that's only about one of them.
	if len(c.Guest) > 0 && !c.Guest.has("*") && len(m.Guests) > 1 && x.all {
		return nil, false
	}
	if len(c.Guest) > 0 && !one(&t, x, m.Guests, func(v string) []check {
		return []check{{"address of a guest", v, true, c.Guest.has("*") || c.Guest.has(v), guestOf{}}}
	}) {
		return nil, false
	}
	if len(c.Name) > 0 && !one(&t, x, m.Names, func(n string) []check { return []check{words("name", c.Name, n)} }) {
		return nil, false
	}
	if c.Randomized != nil {
		if *c.Randomized != m.Randomized {
			return nil, false
		}
		t = append(t, fmt.Sprintf("randomized %t", m.Randomized))
	}
	if d := c.DHCP; d != nil && !one(&t, x, m.DHCP, func(x DHCP) []check {
		return []check{words("dhcp.class", d.Class, x.Class), exactly("dhcp.options", d.Options, x.Options)}
	}) {
		return nil, false
	}
	if d := c.DHCPv6; d != nil && !one(&t, x, m.DHCPv6, func(x DHCPv6) []check {
		return []check{exactly("dhcpv6.enterprise", d.Enterprise, x.Enterprise), words("dhcpv6.class", d.Class, x.Class), exactly("dhcpv6.options", d.Options, x.Options)}
	}) {
		return nil, false
	}
	if d := c.MDNS; d != nil && !one(&t, x, m.MDNS, func(x MDNS) []check {
		all := []check{exactly("mdns.service", d.Service, x.Service), words("mdns.name", d.Name, x.Name)}
		keys := make([]string, 0, len(d.Text))
		for k := range d.Text {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			all = append(all, words("mdns.text."+k, d.Text[k], x.Text[k]))
		}
		return all
	}) {
		return nil, false
	}
	if d := c.UPnP; d != nil && !one(&t, x, m.UPnP, func(x UPnP) []check {
		return []check{
			words("upnp.type", d.Type, x.Type), words("upnp.server", d.Server, x.Server),
			words("upnp.manufacturer", d.Manufacturer, x.Manufacturer), words("upnp.model", d.Model, x.Model),
		}
	}) {
		return nil, false
	}
	if d := c.Service; d != nil && !one(&t, x, m.Services, func(x Service) []check {
		at := port{x.UDP, x.Port}
		hasAny := func(what string, want list, have []string) check {
			if len(want) == 0 {
				return check{}
			}
			i := slices.IndexFunc(have, want.has)
			c := check{what: what, wanted: true, fits: i >= 0}
			if i >= 0 {
				c.value = have[i]
			}
			return c
		}
		return []check{
			{"port", at.String(), len(d.Port) > 0, slices.Contains(d.Port, at), nil}, exactly("protocol", d.Protocol, x.Protocol),
			words("product", d.Product, x.Product), words("os", d.OS, x.OS), exactly("app", d.App, x.App), words("version", d.Version, x.Version),
			words("title", d.Title, x.Title), words("server", d.Server, x.Server), words("cert", d.Cert, x.Cert), words("issuer", d.Issuer, x.Issuer), words("banner", d.Text, x.Text),
			exactly("ssh.hassh", d.Hassh, x.Hassh), exactly("ssh.key_type", d.KeyType, x.KeyType),
			hasAny("ssh.kex", d.Kex, x.Kex), hasAny("ssh.host_key", d.HostKeys, x.HostKeys),
			hasAny("ssh.cipher", d.Ciphers, x.Ciphers), hasAny("ssh.mac", d.MACs, x.MACs),
			hasAny("smb.version", d.SMBVersion, x.SMBVersions), exactly("smb.signing", d.SMBSigning, x.SMBSigning),
		}
	}) {
		return nil, false
	}
	for _, p := range c.Ports {
		i := slices.IndexFunc(m.Services, func(x Service) bool { return p == port{x.UDP, x.Port} })
		if i < 0 {
			return nil, false
		}
		x.comes(m.Services[i].Origin)
		t.add("port", p.String())
	}
	for _, name := range c.Announces {
		i := slices.IndexFunc(m.MDNS, func(x MDNS) bool { return strings.EqualFold(x.Service, name) })
		if i < 0 {
			return nil, false
		}
		x.comes(m.MDNS[i].Origin)
		t.add("mdns.service", name)
	}
	if d := c.LLDP; d != nil && !one(&t, x, m.Neighbors, func(x Neighbor) []check {
		all := []check{words("lldp.description", d.Description, x.Description)}
		if len(d.Capability) > 0 {
			i := slices.IndexFunc(x.Capabilities, d.Capability.has)
			c := check{what: "lldp.capability", wanted: true, fits: i >= 0}
			if i >= 0 {
				c.value = x.Capabilities[i]
			}
			all = append(all, c)
		}
		return all
	}) {
		return nil, false
	}
	if d := c.MED; d != nil && !one(&t, x, m.MED, func(x MED) []check {
		return []check{
			exactly("med.class", d.Class, fmt.Sprint(x.Class)), words("med.maker", d.Maker, x.Maker), words("med.model", d.Model, x.Model),
			words("med.firmware", d.Firmware, x.Firmware), words("med.serial", d.Serial, x.Serial), words("med.asset", d.Asset, x.Asset),
		}
	}) {
		return nil, false
	}
	if d := c.Answer; d != nil && !one(&t, x, m.Answers, func(x Answer) []check {
		return []check{
			{"proxied", fmt.Sprint(x.Proxied), d.Proxied, x.Proxied, nil}, {"not proxied", "", !d.Proxied, !x.Proxied, nil},
			exactly("answer.rule", d.Rule, x.Rule), words("answer.version", d.Version, x.Version),
			words("answer.maker", d.Maker, x.Maker), words("answer.model", d.Model, x.Model), words("answer.firmware", d.Firmware, x.Firmware),
		}
	}) {
		return nil, false
	}
	if c.SNMP != nil {
		x.comes(Origin{ClueSNMP, m.PolledAt})
	}
	if d := c.SNMP; d != nil && !one(&t, x, []SNMP{m.SNMP}, func(x SNMP) []check {
		under := slices.ContainsFunc(d.Under, func(o string) bool { return x.ObjectID == o || strings.HasPrefix(x.ObjectID, o+".") })
		return []check{{"snmp.object_id", x.ObjectID, len(d.Under) > 0, under, nil}, words("snmp.description", d.Description, x.Description)}
	}) {
		return nil, false
	}
	if len(c.AnswersAs) > 0 {
		if !c.AnswersAs.has(m.AnswersAs) {
			return nil, false
		}
		t.add("snmp.answers_as", m.AnswersAs)
	}
	if d := c.SNMP; d != nil && len(d.Interface) > 0 && !one(&t, x, m.Interfaces, func(v string) []check { return []check{words("snmp.interface", d.Interface, v)} }) {
		return nil, false
	}
	if d := c.SNMP; d != nil && len(d.Model)+len(d.Software) > 0 && !one(&t, x, m.Units, func(u Unit) []check {
		return []check{words("entity.model", d.Model, u.Model), words("entity.software", d.Software, u.Software)}
	}) {
		return nil, false
	}
	for _, d := range c.Does {
		if !does[d](m.Evidence) {
			return nil, false
		}
		t = append(t, d)
	}
	return t, true
}
