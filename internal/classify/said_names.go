package classify

import "regexp"

// engineOf finds the number of a company in what a worker writes down of an SNMP engine's ID. Whoever speaks SNMPv3
// gives that ID to anybody who asks, without a login.
var engineOf = regexp.MustCompile(`(?m)^enterprise: ([0-9]{1,10})\b`)

// madeByEngine returns who made a device by the ID of its SNMP engine, and where that was found. Two that differ say
// nothing. A gateway's port can be another device's.
func madeByEngine(m matcher, because *trail) (name, clue string) {
	if m.Gateway {
		return "", ""
	}
	for _, s := range m.Services {
		if s.Protocol != "snmp" {
			continue
		}
		found := engineOf.FindStringSubmatch(s.Text)
		if found == nil {
			continue
		}
		switch by := MakerByNumber("1.3.6.1.4.1." + found[1]); {
		case by == "" || by == name:
		case name != "":
			return "", ""
		default:
			name, clue = by, s.Clue
			because.add("snmp.engine", found[0])
		}
	}
	return name, clue
}

// written are models as devices give them in a protocol, and what's on the box instead.
var written = []struct {
	said *regexp.Regexp
	box  string
}{
	// Polycom's telephones have their line, and then a short form of it with the number.
	{regexp.MustCompile(`^(?:Polycom)?SoundPointIP-SPIP_([0-9A-Za-z]+)$`), "SoundPoint IP $1"},
	{regexp.MustCompile(`^(?:Polycom)?SoundStationIP-SSIP_([0-9A-Za-z]+)$`), "SoundStation IP $1"},
	{regexp.MustCompile(`^(?:Polycom)?VVX-VVX_([0-9A-Za-z]+)$`), "VVX $1"},
}

// modelCalled returns what's on the box for a model that a device names in its own way. Any other stays as it is.
func modelCalled(said string) string {
	for _, w := range written {
		if w.said.MatchString(said) {
			return w.said.ReplaceAllString(said, w.box)
		}
	}
	return said
}
