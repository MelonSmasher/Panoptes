package classify

import (
	"maps"
	"slices"
	"strings"
	"sync"
)

// system is an operating system, or a family of them.
type system struct {
	name string // for people
	in   string // the family that it belongs to, or what it's built on. Empty for the families that nothing is above.
}

// ofGear are the systems of what others reach the network through. A port of such a device can be somebody else's, whom
// it forwards it to, so no port says anything about its system unless it's one of these.
var ofGear = []string{"routeros", "swos", "pfsense", "opnsense", "fortios", "unifi", "edgeos", "openwrt", "vyos", "pan-os", "fritz-os", "sonicos", "airos"} //nolint:misspell // a name

// systems are all that a device can run. Their keys never change: searches, reports and logos go by them.
//
// A product with a system of its own that's built on another one is below that, such as unifi below linux. What speaks
// for the product speaks for the other as well, and never against it.
var systems = map[string]system{
	"windows": {"Windows", ""},

	"apple":         {"Apple OS", ""},
	"macos":         {"macOS", "apple"},
	"ios-or-ipados": {"iOS or iPadOS", "apple"},
	"ios":           {"iOS", "ios-or-ipados"},
	"ipados":        {"iPadOS", "ios-or-ipados"},
	"tvos":          {"tvOS", "apple"},
	"watchos":       {"watchOS", "apple"},

	"linux":         {"Linux", ""},
	"android":       {"Android", "linux"},
	"debian":        {"Debian", "linux"},
	"proxmox":       {"Proxmox", "debian"},
	"truenas-scale": {"TrueNAS SCALE", "debian"},
	"vyos":          {"VyOS", "debian"},
	"cumulus":       {"Cumulus Linux", "debian"},
	"edgeos":        {"EdgeOS", "debian"},
	"ubuntu":        {"Ubuntu", "linux"},
	"alpine":        {"Alpine Linux", "linux"},
	"raspbian":      {"Raspbian", "debian"},
	"fedora":        {"Fedora", "linux"},
	"red-hat":       {"Red Hat Enterprise Linux", "linux"},
	"centos":        {"CentOS", "linux"},
	"openwrt":       {"OpenWrt", "linux"},
	"unifi":         {"UniFi", "linux"},
	"airos":         {"airOS", "linux"},
	"dsm":           {"DSM", "linux"},
	"qts":           {"QTS", "linux"},
	"quts-hero":     {"QuTS hero", "linux"},
	"eos":           {"Arista EOS", "linux"},
	"dell-os10":     {"Dell OS10", "debian"},
	"pan-os":        {"PAN-OS", "linux"},
	"sfos":          {"Sophos Firewall OS", "linux"},
	"dd-os":         {"DD OS", "linux"},
	"purity-fa":     {"Purity//FA", "linux"},

	"bsd":      {"BSD", ""},
	"freebsd":  {"FreeBSD", "bsd"},
	"openbsd":  {"OpenBSD", "bsd"},
	"netbsd":   {"NetBSD", "bsd"},
	"pfsense":  {"pfSense", "freebsd"},
	"opnsense": {"OPNsense", "freebsd"},
	"truenas":  {"TrueNAS CORE", "freebsd"},
	"ontap":    {"ONTAP", "freebsd"},
	"onefs":    {"OneFS", "freebsd"},

	"cisco-ios":     {"Cisco IOS", ""},
	"ios-xe":        {"Cisco IOS XE", ""},
	"nx-os":         {"Cisco NX-OS", ""},
	"ios-xr":        {"Cisco IOS XR", ""},
	"cisco-asa":     {"Cisco ASA", ""},
	"cisco-phoneos": {"Cisco PhoneOS", ""},
	"polycom-uc":    {"Polycom UC Software", ""},
	"hiveos":        {"HiveOS (IQ Engine)", ""},
	"exos":          {"ExtremeXOS", ""},
	"junos":         {"Junos", ""},
	"arubaos":       {"ArubaOS", ""},
	"arubaos-cx":    {"AOS-CX", ""},
	"aos-switch":    {"AOS-Switch", ""},
	"comware":       {"Comware", ""},
	"vrp":           {"Huawei VRP", ""},
	"routeros":      {"RouterOS", ""}, //nolint:misspell // its name
	"swos":          {"SwOS", ""},
	"fortios":       {"FortiOS", ""},
	"ironware":      {"IronWare", ""},
	"dell-os":       {"Dell Networking OS", ""},
	"esxi":          {"VMware ESXi", ""},
	"alliedware":    {"AlliedWare Plus", ""},
	"aos-omni":      {"Alcatel-Lucent AOS", ""},
	"sonicos":       {"SonicOS", ""},
	"chrome-os":     {"ChromeOS", ""},
	"fritz-os":      {"FRITZ!OS", "linux"},
	// Each generation of these cards counts its versions by itself, so they're two systems.
	"apc-card-2": {"APC Network Management Card 2", ""},
	"apc-card-3": {"APC Network Management Card 3", ""},
}

// Systems returns the keys of all systems, in alphabetical order.
func Systems() []string { return slices.Sorted(maps.Keys(systems)) }

// SystemName returns a system's name for people, such as "Cisco IOS" for cisco-ios. It's empty for an unknown key.
func SystemName(key string) string { return systems[key].name }

// SystemSpellings returns the words that people have for a system, besides its key.
func SystemSpellings(key string) []string {
	if key == "red-hat" {
		return []string{SystemName(key), "RHEL"}
	}
	return []string{SystemName(key)}
}

// IsProductLine says whether a system's name is that of a product line, and goes before the type: a "UniFi switch". Nobody
// calls what it runs that.
func IsProductLine(key string) bool { return key == "unifi" }

// IsFamily says whether other systems belong to a system, as Debian does to Linux.
func IsFamily(key string) bool {
	for _, s := range systems {
		if s.in == key {
			return key != ""
		}
	}
	return false
}

// SystemsAbove returns what a system belongs to, the nearest first: debian and linux for proxmox.
func SystemsAbove(key string) (list []string) {
	for k := systems[key].in; k != ""; k = systems[k].in {
		list = append(list, k)
	}
	return list
}

// byName has the keys by name, and by what the worker calls them where that's different.
var byName = sync.OnceValue(func() map[string]string {
	keys := map[string]string{"mikrotik routeros": "routeros", "synology dsm": "dsm"} //nolint:misspell // names
	for k, s := range systems {
		keys[strings.ToLower(s.name)] = k
	}
	return keys
})

// systemCalled returns the key of the system that a port names, or "". Windows comes with a version, such as 10.0.22631.
func systemCalled(name string) string {
	name = strings.ToLower(name)
	if strings.HasPrefix(name, "windows ") {
		return "windows"
	}
	return byName()[name]
}

// common returns the closest system that both are, or belong to. It's empty if they have nothing in common.
func common(a, b string) string {
	for _, k := range append([]string{a}, SystemsAbove(a)...) {
		if within(b, k) {
			return k
		}
	}
	return ""
}

// within says whether a system is another one, or below it.
func within(key, family string) bool {
	return key == family || slices.Contains(SystemsAbove(key), family)
}
