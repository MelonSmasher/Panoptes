package match

import (
	"regexp"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

var polycomVersion = regexp.MustCompile(`^(\d{1,2})\.\d{1,2}\.\d{1,3}\.\d{1,5}$`)

// polycomOn is for Polycom's telephones. All of them have UC Software, and each kind of telephone has its own versions of it: the
// SoundPoint IP is repaired in 4.0.14.1580, and the VVX in 5.9.3.2857. So a CVE that doesn't say which telephones it's about says
// nothing about any of them: the two of 2018 are about the VVX by their texts.
func polycomOn(m Machine) (Itself, bool) {
	v := polycomVersion.FindStringSubmatch(m.Firmware)
	if m.Maker != "Polycom" || v == nil {
		return Itself{}, false
	}
	it := Itself{
		ByFirmware: true, Product: "Polycom UC Software", Version: m.Firmware, OnlyNamed: true,
		CPE: cpe.Name{Part: "o", Vendor: "polycom", Product: "unified_communications_software", Version: m.Firmware}.String(),
	}
	if v[1] == "1" || v[1] == "2" || v[1] == "3" {
		it.Product, it.Doubt = "Polycom SIP software", OlderLine // that's what it was called before, and nobody writes about it any more
	}
	if m.ModelIsSure && m.Model != "" {
		it.Models = []string{cpe.Name{Part: "h", Vendor: "polycom", Product: nvdModel(m.Model), Version: cpe.NA}.String()}
	}
	return it, true
}
