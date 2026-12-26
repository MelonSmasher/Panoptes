package match

import (
	"regexp"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

var (
	iloModel   = regexp.MustCompile(`^iLO ([4-7])$`)
	iloVersion = regexp.MustCompile(`^\d{1,2}\.\d{2}[a-z]?$`)
)

// iloOn is for the controllers in HPE's servers. Each generation has versions of its own, and the NVD a product for each. The
// machines in its records are the servers that the controller is in. By their texts, all of them are about any iLO of that generation.
func iloOn(m Machine) (Itself, bool) {
	g := iloModel.FindStringSubmatch(m.Model)
	if m.Maker != "HP" && m.Maker != "HPE" || g == nil || !m.ModelIsSure || !iloVersion.MatchString(m.Firmware) {
		return Itself{}, false
	}
	return Itself{
		ByFirmware: true, Product: m.Model, Version: m.Firmware, AnyMachine: true,
		CPE: cpe.Name{Part: "o", Vendor: "hpe", Product: "integrated_lights-out_" + g[1] + "_firmware", Version: m.Firmware}.String(),
	}, true
}
