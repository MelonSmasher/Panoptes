package match

import (
	"regexp"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// axisOS is what Axis' cameras run. The lines are those that get repairs for longer. The NVD has a name of its own for most of
// them, after the year that they're from, and in some records it goes by the numbers.
var axisOS = sideBySide{
	product: cpe.Product{Vendor: "axis", Name: "axis_os"},
	lines:   []string{"6.50", "8.40", "9.80", "10.12", "11.11"},
	named:   map[string]string{"axis_os_2016": "6.50", "axis_os_2018": "8.40", "axis_os_2020": "9.80", "axis_os_2022": "10.12", "axis_os_2024": "11.11"},
}

var axisVersion = regexp.MustCompile(`^\d{1,2}\.\d{1,3}(\.\d{1,4}){0,3}$`)

// axisOn is for Axis' devices. Before 6.50, the NVD has the firmware of each model as a product of its own.
func axisOn(m Machine) (Itself, bool) {
	if m.Maker != "Axis" || !axisVersion.MatchString(m.Firmware) {
		return Itself{}, false
	}
	it := Itself{ByFirmware: true, Product: "AXIS OS", Version: m.Firmware}
	if m.ModelIsSure && m.Model != "" {
		it.Models = []string{cpe.Name{Part: "h", Vendor: "axis", Product: nvdModel(m.Model), Version: cpe.NA}.String()}
	}
	if cpe.ParseVersion(axisOS.product, m.Firmware).Compare(cpe.ParseVersion(axisOS.product, "6.50")) >= 0 {
		it.CPE = cpe.Name{Part: "o", Vendor: "axis", Product: "axis_os", Version: m.Firmware}.String()
		return it, true
	}
	if len(it.Models) == 0 {
		return Itself{}, false
	}
	it.CPE = cpe.Name{Part: "o", Vendor: "axis", Product: nvdModel(m.Model) + "_firmware", Version: m.Firmware}.String()
	return it, true
}

// nvdModel writes a model as the NVD does.
func nvdModel(model string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(model)), " ", "_")
}
