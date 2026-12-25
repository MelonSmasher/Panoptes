package snmp

import (
	_ "embed" // for Cisco's list
	"fmt"
	"regexp"
	"strings"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Some versions of Cisco IOS and IOS XE can restart when somebody reads their LLDP neighbors, over SNMP or in the CLI. Cisco
// says that it takes "a specific state", or certain frames from somebody nearby, and that there's no workaround. So nothing
// of LLDP is asked there. CDP is, and somebody can have LLDP read all the same: see Careful.
//
// https://www.cisco.com/c/en/us/support/docs/csa/cisco-sa-lldp-dos-sBnuHSjT.html
//
//go:embed ios_lldp.txt
var iosLLDPList string

var iosLLDP = func() map[string]bool {
	all := map[string]bool{}
	for line := range strings.Lines(iosLLDPList) {
		if !strings.HasPrefix(line, "#") {
			for _, v := range strings.Fields(line) {
				all[v] = true
			}
		}
	}
	return all
}()

var (
	isIOSXR     = regexp.MustCompile(`\bIOS[ -]XR\b`)
	iosVersions = regexp.MustCompile(`\bVersion (\d+\.[0-9A-Za-z.()]*[0-9A-Za-z)])`)
	iosZeros    = regexp.MustCompile(`(^|\.)0+(\d)`)
	iosRebuild  = regexp.MustCompile(`[a-z]\d*$`)
)

// iosVersion is whether a device has IOS or IOS XE, and which version, such as 15.2(7)E3 or 16.9.3a. That's empty if it
// doesn't say.
type iosVersion struct {
	is      bool
	version string
}

// iosVersionOf reads the version from what a device says about itself. IOS XE sometimes says 03.07.04E for 3.7.4E.
func iosVersionOf(enterprise uint32, descr string) *iosVersion {
	if enterprise != penCisco || !isCiscoIOS.MatchString(descr) || isIOSXR.MatchString(descr) {
		return &iosVersion{}
	}
	v := &iosVersion{is: true}
	if m := iosVersions.FindStringSubmatch(descr); m != nil {
		v.version = iosZeros.ReplaceAllString(m[1], "$1$2")
	}
	return v
}

// lldpRestarts is whether reading its LLDP neighbors can restart the device. One that doesn't say its version counts. So
// does a rebuild that isn't on the list, such as 16.9.3z, if what it's a rebuild of is.
func (v *iosVersion) lldpRestarts() bool {
	return v != nil && v.is && (v.version == "" || iosLLDP[v.version] || iosLLDP[iosRebuild.ReplaceAllString(v.version, "")])
}

// lldpFixed is the first version of IOS XE after this one that isn't on Cisco's list. For IOS itself, that depends on the
// device, and Cisco has no list of it.
func (v *iosVersion) lldpFixed() string {
	switch {
	case strings.HasPrefix(v.version, "16.9."):
		return "16.9.8"
	case strings.HasPrefix(v.version, "16."):
		return "16.12.5"
	case strings.HasPrefix(v.version, "17."):
		return "17.3.3"
	}
	return ""
}

// noLLDP returns why the LLDP neighbors of a device aren't asked for, or nil if they are.
func (s *session) noLLDP(p profile) *envelopev1.SnapshotError {
	v := s.limits.ios
	if _, is := p.(ciscoIOS); v == nil && (is || s.limits.enterprise == penCisco) {
		v = &iosVersion{is: true} // it hasn't said anything yet
	}
	switch {
	case v == nil || !v.is, s.device.Careful == CarefulAnyway:
		return nil // the setting isn't about LLDP on any other device
	case s.device.Careful == CarefulNever:
		return notAsked(lldpRemTable, turnedOff)
	case !v.lldpRestarts():
		return nil
	}
	const bug = "cisco-sa-lldp-dos-sBnuHSjT, CVE-2021-34703"
	message := fmt.Sprintf("version %s of Cisco's software can restart the device when somebody reads its LLDP neighbors (%s); ", v.version, bug)
	switch fixed := v.lldpFixed(); {
	case v.version == "":
		message = fmt.Sprintf("some versions of Cisco IOS can restart the device when somebody reads its LLDP neighbors (%s), and it doesn't say which version it has", bug)
	case fixed != "":
		message += "update it to " + fixed + " or newer to see them"
	default:
		message += "Cisco's Software Checker names the versions for this device that don't, and with one of those they're read again"
	}
	return notAsked(lldpRemTable, message)
}
