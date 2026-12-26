package match

import (
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// system is the operating system that a service has named.
type system struct {
	family family
	// product is the one that the NVD has for it, if it's that precise.
	product cpe.Product
	// packaged says that the software comes from a distribution, and is repaired by it.
	packaged bool
}

type family string

const (
	windows family = "windows"
	linux   family = "linux"
	bsd     family = "bsd"
	apple   family = "apple"
	device  family = "device" // something with an operating system of its own
)

// systems are the ones that internal/enrich/probe can tell, by its names for them.
var systems = map[string]system{
	"Ubuntu":                   {linux, cpe.Product{Vendor: "canonical", Name: "ubuntu_linux"}, true},
	"Debian":                   {linux, cpe.Product{Vendor: "debian", Name: "debian_linux"}, true},
	"Raspbian":                 {linux, cpe.Product{Vendor: "raspbian", Name: "raspbian"}, true},
	"Alpine Linux":             {linux, cpe.Product{Vendor: "alpinelinux", Name: "alpine_linux"}, true},
	"CentOS":                   {linux, cpe.Product{Vendor: "centos", Name: "centos"}, true},
	"Red Hat Enterprise Linux": {linux, cpe.Product{Vendor: "redhat", Name: "enterprise_linux"}, true},
	"Fedora":                   {linux, cpe.Product{Vendor: "fedoraproject", Name: "fedora"}, true},
	"FreeBSD":                  {bsd, cpe.Product{Vendor: "freebsd", Name: "freebsd"}, true},
	"OpenBSD":                  {bsd, cpe.Product{Vendor: "openbsd", Name: "openbsd"}, true},
	"MikroTik RouterOS":        {device, cpe.Product{Vendor: "mikrotik", Name: "routeros"}, true}, //nolint:misspell // its name
	"Synology DSM":             {device, cpe.Product{Vendor: "synology", Name: "diskstation_manager"}, true},
	"Cisco IOS":                {device, cpe.Product{Vendor: "cisco", Name: "ios"}, false},
	"Windows":                  {windows, cpe.Product{Vendor: "microsoft", Name: "windows"}, false},
	"Linux":                    {family: linux},
}

// systemOf returns the system that a service has named, which has this software. Apache httpd takes what
// it says from whoever built it: "(Unix)" from its makers, and "(Rocky Linux)" or "(AlmaLinux)" from a
// distribution. The scanner only calls those Linux.
func systemOf(os string, software []name) system {
	s := systems[os]
	if s.family == linux && slices.ContainsFunc(software, func(n name) bool { return n.Key().Canonical() == httpd }) {
		s.packaged = true
	}
	return s
}

var httpd = cpe.Product{Vendor: "apache", Name: "http_server"}

// vague reports whether the service hasn't said which system it is, or not which Linux.
func (s system) vague() bool {
	return s.product == cpe.Product{} && (s.family == "" || s.family == linux)
}

// familyOf returns what kind of operating system a criterion is about.
func familyOf(p cpe.Product) (family, bool) {
	switch {
	case p.Vendor == "microsoft" && strings.HasPrefix(p.Name, "windows"):
		return windows, true
	case p.Vendor == "apple":
		return apple, true
	case p.Name == "freebsd" || p.Name == "openbsd" || p.Name == "netbsd" || p.Name == "dragonfly_bsd":
		return bsd, true
	case strings.Contains(p.Name, "linux") || p.Name == "fedora" || p.Name == "centos" || p.Name == "raspbian" || p.Name == "leap" || p.Name == "opensuse":
		return linux, true
	}
	return "", false
}

// is reports whether this can be the platform that a criterion means. ranged says that it's only for
// some versions of it, and nobody knows which one this is.
func (s system) is(want cpe.Name, ranged bool) truth {
	if want.Part != "o" || s.family == "" {
		return unknown
	}
	family, known := familyOf(want.Key())
	switch {
	case !known && s.product != (cpe.Product{}):
		// It's some device's own system, and this one is known to have another.
		if want.Key() != s.product {
			return false_
		}
		return unknown
	case !known:
		return unknown
	case family != s.family:
		return false_
	case want.Key() == s.product:
		// A criterion without a version means all of them. Which one this is, nobody said.
		if ranged || specific(want.Version) || specific(want.Update) {
			return unknown
		}
		return true_
	case want.Key() == kernel:
		if ranged || specific(want.Version) {
			return unknown
		}
		return true_
	case family == windows, s.product == cpe.Product{}:
		return unknown // one of them, but which?
	}
	return false_ // another distribution
}

var kernel = cpe.Product{Vendor: "linux", Name: "linux_kernel"}

// anyLinux reports whether a name stands for Linux or Unix of any kind. That's what most servers run, so it's no
// reason for doubt if nobody has said it.
func anyLinux(name string) bool { return name == "linux" || name == "linux_kernel" || name == "unix" }

// near reports whether something speaks for the system that a criterion means, if it isn't known for sure. Either
// it's the right one, and only its version isn't known, or it's any Linux, and nobody has said anything else.
func (s system) near(want cpe.Name) bool {
	if want.Part != "o" {
		return false
	}
	family, _ := familyOf(want.Key())
	return want.Key() == s.product || anyLinux(want.Product) || family == windows && s.family == windows
}

// runs reports whether software for one platform can be what's running here.
func (s system) runs(target string) truth {
	if !specific(target) {
		return true_
	}
	var want family
	switch target {
	case "windows", "windows_nt", "win32", "x64_windows":
		want = windows
	case "linux", "linux_kernel", "unix":
		want = linux
	case "macos", "mac_os_x", "mac_os", "iphone_os", "ipados":
		want = apple
	case "freebsd", "openbsd", "netbsd":
		want = bsd
	default:
		return unknown
	}
	switch s.family {
	case "":
		return unknown
	case want:
		return true_
	}
	if target == "unix" && s.family == bsd {
		return true_
	}
	return false_
}
