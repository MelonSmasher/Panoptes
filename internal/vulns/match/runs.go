package match

import "github.com/melonsmasher/panoptes/internal/vulns/cpe"

// runs are the systems whose versions can be compared, by their keys in package classify. Whoever adds one reads its CVEs
// first: how the NVD calls it, what its versions look like there, and whether its maker repairs several lines side by side.
//
// Not in here are systems that only say a part of their version, such as Windows without its updates, and distributions,
// which repair old versions of their packages.
var runs = map[string]cpe.Product{
	"exos": cpe.EXOS,
}

// Runs returns the CPE name of the system that a device runs itself, or false if its versions can't be compared.
func Runs(system, version string) (string, bool) {
	p, ok := runs[system]
	if !ok || version == "" {
		return "", false
	}
	n := cpe.Name{Part: p.Part(), Vendor: p.Vendor, Product: p.Name, Version: version}
	if again, err := cpe.Parse(n.String()); err != nil || !again.HasVersion() {
		return "", false
	}
	if _, ok := cpe.ReadEXOS(version); p == cpe.EXOS && !ok {
		return "", false
	}
	return n.Normalize().String(), true
}
