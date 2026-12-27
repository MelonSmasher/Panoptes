package match

import (
	"regexp"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Palo Alto Networks, Juniper and Arista name a repair for each release or branch. Most CVEs of the first two only matter if something is
// switched on, and nothing passes that on. For Arista, hardly anybody else has looked. So whatever fits is only possible.
var (
	panOS     = cpe.Product{Vendor: "paloaltonetworks", Name: "pan-os"}
	junos     = cpe.Product{Vendor: "juniper", Name: "junos"}
	evolved   = cpe.Product{Vendor: "juniper", Name: "junos_os_evolved"}
	aristaEOS = cpe.Product{Vendor: "arista", Name: "eos"}

	panVersion   = regexp.MustCompile(`^(\d{1,2}\.\d{1,2}\.\d{1,3})(?:-(h\d{1,3}))?$`)
	junosVersion = regexp.MustCompile(`^(\d{1,2}\.\d{1,2}(?:[rf]\d{1,3}(?:-s\d{1,3})?|x\d{1,3}-d\d{1,3}(?:-s\d{1,3})?)(?:\.\d{1,3})?)(-evo)?$`)
	eosVersion   = regexp.MustCompile(`^\d\.\d{1,2}\.\d{1,2}(?:\.\d{1,2})?[fm]?$`)
	// junosBuild is the last number of a version of Junos. Advisories and the NVD mostly leave it out.
	junosBuild = regexp.MustCompile(`([a-z]\d+)\.\d+$`)
	// partOfJunos is what a version can have after one that it's a part of: a release of a branch or of a line beside it, or
	// a build of a release.
	partOfJunos = regexp.MustCompile(`^(?:[rfx]\d.*|-d\d.*|\.\d+)$`)
)

// panOSOn is for Palo Alto Networks' firewalls. They only say their version in the ENTITY-MIB, as that of the machine.
func panOSOn(m Machine) (Itself, bool) {
	v := panVersion.FindStringSubmatch(strings.ToLower(m.Firmware))
	if m.System != "pan-os" || v == nil {
		return Itself{}, false
	}
	n := cpe.Name{Part: "o", Vendor: panOS.Vendor, Product: panOS.Name, Version: v[1], Update: v[2]}
	return Itself{ByFirmware: true, Product: "PAN-OS", Version: m.Firmware, CPE: n.String(), Doubt: Conditional}, true
}

// junosOn is for Juniper's switches, routers and firewalls. Junos OS Evolved is another system with versions of its own, and says so at
// the end of them. Many CVEs are only about some series, such as the firewalls, so the model says which ones can't be about this device.
func junosOn(m Machine) (Itself, bool) {
	v := junosVersion.FindStringSubmatch(strings.ToLower(m.Version))
	if m.System != "junos" || v == nil {
		return Itself{}, false
	}
	p, name := junos, "Junos OS"
	if v[2] != "" {
		p, name = evolved, "Junos OS Evolved"
	}
	n := cpe.Name{Part: "o", Vendor: p.Vendor, Product: p.Name, Version: v[1]}
	it := Itself{Product: name, Version: m.Version, CPE: n.String(), Doubt: Conditional, MaybeModels: !m.ModelIsSure}
	units := m.Units
	if it.Stack = len(units) > 0; !it.Stack {
		units = []string{m.Model}
	}
	for _, unit := range units {
		if j, ok := cpe.ReadJuniper(unit); ok {
			it.Models = append(it.Models, cpe.Name{Part: "h", Vendor: junos.Vendor, Product: j.String(), Version: cpe.NA}.String())
		} else {
			it.MaybeModels = true // this one can be anything
		}
	}
	return it, true
}

// eosOn is for Arista's switches. A CVE that's about some of them has a list of models in the NVD. A switch that's on it is one of them. The
// others can be, too, because the list is of one day, and often names the cards of a chassis.
func eosOn(m Machine) (Itself, bool) {
	version := strings.ToLower(m.Version)
	if m.System != "eos" || !eosVersion.MatchString(version) {
		return Itself{}, false
	}
	n := cpe.Name{Part: "o", Vendor: aristaEOS.Vendor, Product: aristaEOS.Name, Version: version}
	it := Itself{Product: "Arista EOS", Version: m.Version, CPE: n.String(), Doubt: Conditional, MaybeModels: true}
	if m.Model != "" {
		it.Models = []string{cpe.Name{Part: "h", Vendor: aristaEOS.Vendor, Product: nvdModel(m.Model), Version: cpe.NA}.String()}
	}
	return it, true
}

// junosUpTo returns the version for comparing it with the last affected one. For the NVD, 20.3 is the version and "r1-s2" the update, so
// "up to 20.3" means all of 20.3. And 22.4R3-S1.5 is a build of 22.4R3-S1, and not a later one.
func junosUpTo(have cpe.Name, last string) cpe.Name {
	last = strings.ToLower(last)
	if rest, ok := strings.CutPrefix(have.Version, last); ok && last != "" && partOfJunos.MatchString(rest) {
		have.Version = last
	}
	return have
}

// sameJunos reports whether a version of Junos is the one that the NVD names. It has 23.2R1-S2 as an update, "r1-s2" of 23.2, and any
// update means all of the branch.
func sameJunos(have, want cpe.Name) bool {
	if want.Update == cpe.Any {
		rest, ok := strings.CutPrefix(have.Version, strings.ToLower(want.Version))
		return ok && (rest == "" || rest[0] == '-' || partOfJunos.MatchString(rest))
	}
	p := have.Key()
	full := want.Base()
	if specific(want.Update) {
		full = ParseFull(p, want)
	}
	return cpe.ParseVersion(p, junosBuild.ReplaceAllString(have.Version, "$1")).Compare(full) == 0
}
