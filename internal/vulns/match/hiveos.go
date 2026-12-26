package match

import (
	"regexp"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

var hiveVersion = regexp.MustCompile(`^\d{1,2}\.\d{1,2}r\d{1,2}[a-z]?$`)

// hiveOSOn is for the access points that Extreme took over from Aerohive. HiveOS is called IQ Engine now, and the NVD has it under that
// name. Older and newer models were repaired in different releases, so without the model nothing is sure. Many of them don't say
// their version, and then there's nothing to compare.
func hiveOSOn(m Machine) (Itself, bool) {
	if m.System != "hiveos" || !hiveVersion.MatchString(m.Version) {
		return Itself{}, false
	}
	it := Itself{
		Product: "HiveOS (IQ Engine)", Version: m.Version,
		CPE: cpe.Name{Part: "o", Vendor: "extremenetworks", Product: "iq_engine", Version: m.Version}.String(),
	}
	if m.ModelIsSure && m.Model != "" {
		it.Models = []string{cpe.Name{Part: "h", Vendor: "extremenetworks", Product: nvdModel(m.Model), Version: cpe.NA}.String()}
	}
	return it, true
}
