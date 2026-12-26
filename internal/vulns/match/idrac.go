package match

import (
	"regexp"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// idrac9 is Dell's controller for the servers from 2017 to 2024. The oldest of them stay on 7.00.00 and get repairs there, and the
// others go on to 7.10 and later. A newer server can still have a 7.00.00, and then it needs more than that.
var idrac9 = sideBySide{product: cpe.Product{Vendor: "dell", Name: "idrac9_firmware"}, lines: []string{"7.00.00"}, unclear: true}

// idracVersion are the versions that only iDRAC9 has. Older ones and iDRAC10 both begin with 1 and 2.
var idracVersion = regexp.MustCompile(`^[3-7]\.\d\d\.\d\d\.\d{2,3}$`)

// idracOn is for Dell's controllers.
func idracOn(m Machine) (Itself, bool) {
	if m.Maker != "Dell" || m.Type != "remote management" || !idracVersion.MatchString(m.Firmware) {
		return Itself{}, false
	}
	return Itself{
		ByFirmware: true, Product: "iDRAC9", Version: m.Firmware,
		CPE:    cpe.Name{Part: "o", Vendor: "dell", Product: "idrac9_firmware", Version: m.Firmware}.String(),
		Models: []string{"cpe:2.3:h:dell:idrac9:-:*:*:*:*:*:*:*"},
	}, true
}
