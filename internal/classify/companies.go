package classify

import (
	"bytes"
	"cmp"
	_ "embed" // for the table of companies
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"unicode"

	"go.yaml.in/yaml/v3"

	"github.com/melonsmasher/panoptes/internal/oui"
)

//go:embed companies.yaml
var companyFile []byte

// company is what it says about a device that somebody has its hardware address. The file says what the marks are for.
type company struct {
	name string // what people call it
	mark string // own, docks, cards or parts
	is   string // a type, or nothing
}

// companies are the ones in the table, by registered name in lower case.
type companies struct {
	whole map[string]company
	start []struct {
		with string
		company
	}
	others     map[string]string // what people call those that build for others, by registered name in lower case
	registered []string          // as the file has them
	names      map[string]string // what people call them, by the same without case and signs
	computers  map[string]bool   // whether they sell computers, by what people call them
}

var marks = []string{"own", "docks", "cards", "parts"}

var knownCompanies = sync.OnceValue(func() *companies {
	c, err := loadCompanies(companyFile)
	if err != nil {
		panic(err) // the tests load them too
	}
	return c
})

func loadCompanies(raw []byte) (*companies, error) {
	type table map[string]list
	var groups []struct {
		Of     string `yaml:"of"`
		Is     string `yaml:"is"`
		Own    table  `yaml:"own"`
		Docks  table  `yaml:"docks"`
		Cards  table  `yaml:"cards"`
		Parts  table  `yaml:"parts"`
		Others table  `yaml:"others"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&groups); err != nil {
		return nil, fmt.Errorf("classify: companies: %w", err)
	}
	c := &companies{whole: map[string]company{}, others: map[string]string{}, names: map[string]string{}, computers: map[string]bool{}}
	var problems []error
	for _, g := range groups {
		if t, ok := ParseType(g.Is); g.Is != "" && (!ok || t != g.Is) {
			problems = append(problems, fmt.Errorf("%s: there's no type %q", g.Of, g.Is))
		}
		for i, t := range []table{g.Own, g.Docks, g.Cards, g.Parts} {
			for name, registered := range t {
				c.names[plainly(name)] = name
				c.computers[name] = c.computers[name] || slices.Contains(computers, g.Of)
				if len(registered) == 0 || registered[0] == "" {
					registered = list{name}
				}
				for _, r := range registered {
					x := company{name, marks[i], g.Is}
					c.registered = append(c.registered, r)
					if start, ok := strings.CutSuffix(r, "*"); ok {
						c.start = append(c.start, struct {
							with string
							company
						}{strings.ToLower(start), x})
						continue
					}
					key := strings.ToLower(oui.Clean(r))
					if old, ok := c.whole[key]; ok {
						problems = append(problems, fmt.Errorf("%q is in there twice, as %s and as %s", r, old.name, name))
					}
					c.whole[key] = x
				}
			}
		}
	}
	for _, g := range groups {
		for name, registered := range g.Others {
			if len(registered) == 0 || registered[0] == "" {
				registered = list{name}
			}
			for _, r := range registered {
				key := strings.ToLower(oui.Clean(r))
				if c.of(key).name != "" || c.others[key] != "" {
					problems = append(problems, fmt.Errorf("%q is in there twice, and builds for others as %s", r, name))
				}
				c.others[key] = name
				c.registered = append(c.registered, r)
			}
		}
	}
	slices.SortFunc(c.start, func(a, b struct {
		with string
		company
	}) int {
		return strings.Compare(b.with, a.with) // the longer of two that begin alike comes first
	})
	slices.Sort(c.registered)
	return c, errors.Join(problems...)
}

// of returns the company with a registered name, in the form that ingest stores.
func (c *companies) of(registered string) company {
	key := strings.ToLower(registered)
	if x, ok := c.whole[key]; ok {
		return x
	}
	for _, x := range c.start {
		if rest, ok := strings.CutPrefix(key, x.with); ok && (rest == "" || !isWord(rest[0]) || !isWord(x.with[len(x.with)-1])) {
			return x.company
		}
	}
	return company{}
}

// PartBy returns what people call a company whose hardware address says nothing about who made a device, because its network
// cards, boards or whole devices are sold under other names. It's empty for any other. The name is in the form that ingest
// stores.
func PartBy(registered string) string {
	c := knownCompanies()
	if x := c.of(registered); x.mark == "cards" {
		return x.name
	}
	return c.others[strings.ToLower(registered)]
}

// called returns what people call a company that a device names in its own words: HP for "Hewlett-Packard" and Epson for
// "EPSON". It's empty for one that isn't in the table.
func (c *companies) called(name string) string {
	name = cmp.Or(brands[plainly(name)], name)
	if x, ok := c.names[plainly(name)]; ok {
		return x
	}
	return cmp.Or(c.of(name).name, c.of(strings.ReplaceAll(name, "-", " ")).name)
}

// computers are the groups of those on whose devices people install systems and software, and servers are companies in other
// groups that sell such devices as well.
var (
	computers = []string{"computers", "industrial computers", "many kinds", "telephones and tablets", "thin clients"}
	servers   = []string{"Advantech", "Cisco", "H3C", "HPE", "Huawei", "Nokia", "ZTE"}
)

// MakesAppliances reports whether all that a company sells comes with its software, and gets repairs from nobody else: switches,
// cameras or printers, and no computers. maker is what people call it, as in device_facts. If nobody knows the company, it's false.
// That decides how sure a device's vulnerabilities are, so whoever changes it raises match.Rules.
func MakesAppliances(maker string) bool {
	c := knownCompanies()
	name := c.called(maker)
	sells, known := c.computers[name]
	return known && !sells && !slices.Contains(servers, name)
}

// Comes says whether software comes with the firmware of the device that it's on. Then nobody can update it by itself.
type Comes int

const (
	// NoFirmware means that it doesn't, as on a computer, or that nobody knows.
	NoFirmware Comes = iota
	// WithFirmware means that it does.
	WithFirmware
	// MaybeWithFirmware means that some of it does, and that people can also have installed some, as packages or in containers.
	MaybeWithFirmware
)

// withFirmware are the types of devices whose software comes with their firmware, whoever has made them. A router and a firewall can also be a
// computer on which somebody has installed all of it, so there it takes the maker.
var withFirmware = []string{
	"bridge", "broadband router", "hub", "power-device", "print server", "printer", "remote management", "switch", "terminal server",
	"VoIP adapter", "VoIP phone", "WAP", "webcam",
}

// withPackages are the systems whose software people install and update by itself, whatever the computer is there for: a camera can be a
// Raspberry Pi. That one is there by its maker as well, because it often doesn't say what it runs.
var withPackages = []string{"alpine", "centos", "debian", "fedora", "freebsd", "macos", "netbsd", "openbsd", "openwrt", "proxmox", "raspbian", "red-hat", "ubuntu", "windows"}

// FirmwareOf says it for a device of a type, by a maker and with a system, as in device_types and device_facts. Any of them can be empty. A maker
// that's only probable says less than a type that says that it's a computer.
func FirmwareOf(typ, maker string, probably bool, system string) Comes {
	switch {
	case slices.Contains(withPackages, system) || maker == "Raspberry Pi":
		return NoFirmware
	case typ == "storage-misc":
		return MaybeWithFirmware
	case MakesAppliances(maker) && (!probably || typ != General) || slices.Contains(withFirmware, typ):
		return WithFirmware
	}
	return NoFirmware
}

// brands are what's written on a device whose maker gives the name of the company behind it.
var brands = map[string]string{"signify": "Philips", "signifynetherlands": "Philips", "royalphilipselectronics": "Philips"}

// plainly returns the letters and digits of a name, in lower case.
func plainly(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, name)
}

// companyNamed gives a rule what people call a company.
type companyNamed struct{}

func (companyNamed) parts(registered string) map[string]string {
	return map[string]string{Maker: knownCompanies().of(registered).name}
}
