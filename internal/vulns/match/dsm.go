package match

import (
	"cmp"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// dsm is what Synology's storage runs. Each release gets updates of its own: 7.2.1-69057-2 and 7.2.2-72806-1.
var dsm = sideBySide{product: cpe.Product{Vendor: "synology", Name: "diskstation_manager"}, own: dsmOwn}

// dsmBuilds says which release a build is of. The devices leave out the third number: 7.2.1-69057 announces 7.2 and 69057. It's from
// archive.synology.com/download/Os/DSM, and for older builds from Synology's CVE records.
//
// Nothing depends on this being complete. A build that isn't in here is compared by its number, because each release has another
// one, and a later release a higher one. Only what a record says about a release without a build can't be decided then.
var dsmBuilds = map[int]string{
	25423: "6.2.3", 25426: "6.2.3", 25553: "6.2.4", 25556: "6.2.4",
	42218: "7.0.1", 42661: "7.1", 42962: "7.1.1",
	64561: "7.2", 64570: "7.2", 69057: "7.2.1", 72806: "7.2.2",
	81180: "7.3", 86003: "7.3.1", 86009: "7.3.2",
	90075: "7.4", 90080: "7.4.1",
}

// dsmVersion is a version of DSM. What isn't known is -1: of a device often the third number and the update.
type dsmVersion struct{ major, minor, third, build, update int }

// dsmText is how Synology writes it: 7.2.1-69057-2. The NVD also has update_2, 6.2.3_25426 and 6.2.4-25556.4.
var dsmText = regexp.MustCompile(`^(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?(?:[-_](\d{4,6})(?:[-.](?:update[-_ ]?)?(\d{1,3}))?)?$`)

func readDSM(s string) (dsmVersion, bool) {
	m := dsmText.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return dsmVersion{}, false
	}
	number := func(s string) int {
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
		return -1
	}
	return dsmVersion{number(m[1]), number(m[2]), number(m[3]), number(m[4]), number(m[5])}, true
}

// readDevicesDSM reads the version of a device. Without a third number, it's only known if the build is.
func readDevicesDSM(s string) (dsmVersion, bool) {
	v, ok := readDSM(s)
	if !ok || v.build < 0 {
		return dsmVersion{}, false
	}
	if release, known := readDSM(dsmBuilds[v.build]); known && v.third < 0 && release.major == v.major && release.minor == v.minor {
		v.third = max(release.third, 0)
	}
	return v, true
}

// deviceDSM returns the version of a device, if it's DSM.
func deviceDSM(have cpe.Name) (dsmVersion, bool) {
	if have.Key().Canonical() != dsm.product {
		return dsmVersion{}, false
	}
	return readDevicesDSM(have.Version)
}

// release is what it's called without its build, or nothing if the third number isn't known.
func (v dsmVersion) release() string {
	switch {
	case v.third < 0:
		return ""
	case v.third == 0:
		return fmt.Sprintf("%d.%d", v.major, v.minor)
	}
	return fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.third)
}

// after is what comes after the release: the build, and the update if it's known.
func (v dsmVersion) after() string {
	if v.update < 0 {
		return fmt.Sprintf("-%d", v.build)
	}
	return fmt.Sprintf("-%d-%d", v.build, v.update)
}

// against compares the version of a device with one from a record. It returns the lowest and the highest that it can be: -1 is older,
// and 1 is newer. They differ if it goes by something that the device doesn't say.
func (v dsmVersion) against(o dsmVersion) (lowest, highest int) {
	switch {
	case o.build < 0:
		// The record means where a release began, and a device with a build comes after that.
		if c := cmp.Or(cmp.Compare(v.major, o.major), cmp.Compare(v.minor, o.minor)); c != 0 {
			return c, c
		}
		switch {
		case o.third <= 0:
			return 1, 1
		case v.third < 0:
			return -1, 1
		case v.third < o.third:
			return -1, -1
		}
		return 1, 1
	case v.build != o.build:
		c := cmp.Compare(v.build, o.build)
		return c, c
	case v.update >= 0:
		c := cmp.Compare(v.update, max(o.update, 0))
		return c, c
	case o.update <= 0:
		return 0, 1 // the build itself, or some update of it
	}
	return -1, 1
}

// dsmWithin reports whether a device can have a version of a range, and whether all that it can have are in there.
func dsmWithin(v dsmVersion, c Criterion) (some, all, ok bool) {
	for _, text := range []string{c.StartIncluding, c.StartExcluding, c.EndIncluding, c.EndExcluding} {
		if o, ok := readDSM(text); ok && v.third < 0 && o.build == v.build && o.major == v.major && o.minor == v.minor {
			v.third = max(o.third, 0) // the record has the device's build, and says which release that is
		}
	}
	some, all = true, true
	for _, bound := range []struct {
		text        string
		upper, open bool
	}{{c.StartIncluding, false, false}, {c.StartExcluding, false, true}, {c.EndIncluding, true, false}, {c.EndExcluding, true, true}} {
		if bound.text == "" {
			continue
		}
		o, ok := readDSM(bound.text)
		if !ok {
			return false, false, false
		}
		lowest, highest := v.against(o)
		if o.build < 0 && bound.upper != bound.open && v.major == o.major && v.minor == o.minor && (v.third < 0 || v.third == max(o.third, 0)) {
			lowest, highest = -1, 1 // up to and with 6.1 is all of that release, but whether its updates are meant, nobody says
		}
		if bound.upper {
			lowest, highest = -highest, -lowest
		}
		least := 0
		if bound.open {
			least = 1
		}
		some, all = some && highest >= least, all && lowest >= least
	}
	return some, some && all, true
}

// sameDSM compares with a criterion for one version. The NVD has the build or the update of some next to the version.
func sameDSM(v dsmVersion, want cpe.Name) (some, all, ok bool) {
	text := want.Version
	if specific(want.Update) {
		text += "-" + want.Update
	}
	o, ok := readDSM(text)
	switch {
	case !ok:
		return false, false, false
	case o.build < 0:
		if v.major != o.major || v.minor != o.minor || v.third >= 0 && v.third != max(o.third, 0) {
			return false, false, true
		}
		return true, v.third >= 0 && want.Update != cpe.NA, true // without any update, or whatever it has
	case v.build != o.build:
		return false, false, true
	case o.update < 0 && want.Update != cpe.NA:
		return true, true, true
	case v.update < 0:
		return true, false, true
	}
	return v.update == max(o.update, 0), v.update == max(o.update, 0), true
}

// dsmOwn reports whether a version from a record is of the release that a device has. A record that has the device's build also
// says which release that is.
func dsmOwn(device, version string) bool {
	v, ok := readDevicesDSM(device)
	o, ok2 := readDSM(version)
	if !ok || !ok2 {
		return false
	}
	return o.build >= 0 && o.build == v.build || v.third >= 0 && v.major == o.major && v.minor == o.minor && v.third == max(o.third, 0)
}

// dsmBehind reports whether a device can be older than a version that repairs something.
func dsmBehind(device, version string) bool {
	v, ok := readDevicesDSM(device)
	o, ok2 := readDSM(version)
	if !ok || !ok2 || o.build < 0 && v.third < 0 && v.major == o.major && v.minor == o.minor {
		return false
	}
	lowest, _ := v.against(o)
	return lowest < 0
}

// dsmPlaced writes a version from a record so that it says its whole release: 7.5-95000 is the first of 7.5, and of a device it would
// only mean that nobody knows the rest.
func dsmPlaced(version string) string {
	v, ok := readDSM(version)
	if !ok || v.build < 0 || v.third >= 0 {
		return version
	}
	return fmt.Sprintf("%d.%d.0", v.major, v.minor) + v.after()
}

// dsmAfter returns the version after one that still has something.
func dsmAfter(version string) (string, bool) {
	v, ok := readDSM(dsmPlaced(version))
	if !ok || v.build < 0 {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d-%d-%d", v.major, v.minor, v.third, v.build, max(v.update, 0)+1), true
}

// dsmOn is for Synology's storage.
func dsmOn(m Machine) (Itself, bool) {
	v, ok := readDevicesDSM(m.Firmware)
	if m.System != "dsm" || !ok {
		return Itself{}, false
	}
	version := cmp.Or(v.release(), fmt.Sprintf("%d.%d", v.major, v.minor)) + v.after()
	return Itself{
		ByFirmware: true, Product: "Synology DSM", Version: version,
		CPE: cpe.Name{Part: dsm.product.Part(), Vendor: dsm.product.Vendor, Product: dsm.product.Name, Version: version}.String(),
	}, true
}
