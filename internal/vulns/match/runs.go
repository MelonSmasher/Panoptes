package match

import "github.com/melonsmasher/panoptes/internal/vulns/cpe"

// Machine is what's known for certain about a device, from the facts in package classify. What isn't is empty.
type Machine struct {
	// System is the key of its operating system, and Version that one's.
	System, Version string
	// Maker is a company as people call it, and Firmware what the device says that it runs, as it says it.
	Maker, Model, Firmware string
	// Type is what kind of device it is, such as "remote management".
	Type string
	// ModelIsSure says that the model isn't only probable. A probable one can't rule anything out.
	ModelIsSure bool
	// Units are the models of a stack, if they aren't all the same. Then Model is empty, and ModelIsSure is about these.
	Units []string
}

// Itself is what a device runs itself, for comparing it.
type Itself struct {
	// Product and Version are for people: ExtremeXOS 30.7.1.1.
	Product, Version string
	// CPE is the name that's compared, and Models are the names of the machines that the device can be. It's exactly one of
	// them. If there are none, nobody knows.
	CPE    string
	Models []string
	// OnlyNamed says that a CVE only counts if it says which machines it's about.
	OnlyNamed bool
	// MaybeModels says that Models rule nothing out, because they're only probable or not all of them, or the NVD's lists aren't
	// complete. Then another machine is only a doubt.
	MaybeModels bool
	// Stack says that it's all of Models at once, and not one of them.
	Stack bool
	// AnyMachine says that it's the same on every machine, whichever a CVE names.
	AnyMachine bool
	// Doubt is why nothing about it can be sure, if there's a reason.
	Doubt Caveat
	// ByFirmware says that it goes by the firmware, and not by the operating system.
	ByFirmware bool
}

// Service is how it's compared.
func (it Itself) Service() Service {
	return Service{CPEs: []string{it.CPE}, Models: it.Models, OnlyNamed: it.OnlyNamed, MaybeModels: it.MaybeModels, Stack: it.Stack, AnyMachine: it.AnyMachine, Doubt: it.Doubt}
}

// runs are the ways to find out what a device runs itself. The first one that knows counts. Whoever adds one reads its CVEs
// first: how the NVD calls it, what its versions look like there, whether its maker repairs several lines side by side, and
// which machines a CVE is about.
//
// Not in here are systems that only say a part of their version, such as Windows without its updates, and distributions,
// which repair old versions of their packages.
var runs = []func(Machine) (Itself, bool){
	exosOn,
	esxiOn,
	futureSmartOf,
	polycomOn,
	axisOn,
	idracOn,
	iloOn,
	hiveOSOn,
	panOSOn,
	junosOn,
	eosOn,
	dsmOn,
	qnapOn,
}

// Runs returns what a device runs itself, or false if that can't be compared.
func Runs(m Machine) (Itself, bool) {
	for _, find := range runs {
		if it, ok := find(m); ok {
			return it, true
		}
	}
	return Itself{}, false
}

// exosOn is for Extreme's switches.
func exosOn(m Machine) (Itself, bool) {
	if _, ok := cpe.ReadEXOS(m.Version); m.System != "exos" || !ok {
		return Itself{}, false
	}
	n := cpe.Name{Part: "o", Vendor: cpe.EXOS.Vendor, Product: cpe.EXOS.Name, Version: m.Version}
	return Itself{Product: "ExtremeXOS", Version: m.Version, CPE: n.Normalize().String()}, true
}
