package classify

import (
	"regexp"
	"strings"
)

var (
	hiveRelease    = regexp.MustCompile(`^\d+\.\d+r\d+[a-z]?(?:\.\d+)*$`)
	ucRelease      = regexp.MustCompile(`^\d+\.\d+\.\d+(?:\.\d+)?$`)
	aosCXVersion   = regexp.MustCompile(`^[A-Za-z]{2}\.(\d+\.\d+(?:\.\d+)*)$`)
	dottedVersion  = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)*$`)
	appleVersion   = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?$`)
	digitsOnly     = regexp.MustCompile(`^\d+$`)
	ubuntuVersion  = regexp.MustCompile(`^(\d+\.\d{2})(?:\.\d+)?$`)
	ironVersion    = regexp.MustCompile(`^(\d+\.\d+\.\d+[a-z]*\d*(?:_cd\d+)?)(?:T\w+)?$`)
	fortiUnit      = regexp.MustCompile(`^Forti(?:Gate(?:Rugged)?|WiFi)-\S+ v(\d+\.\d+\.\d+),build\d+(?:b\d+)?(?:,| |$)`)
	esxiVersion    = regexp.MustCompile(`^\d+\.\d+\.\d+(?:\.\d+)?-build-\d+$`) // since 9.0, a release has four numbers
	edgeOSVersion  = regexp.MustCompile(`^(\d+\.\d+\.\d+(?:\.\d{1,2})?(?:[-+](?:hotfix|beta|rc)\.\d+)?)(?:\.\d{4,}\.\d{6}\.\d{4})?$`)
	exosVersion    = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)*(?:-patch[0-9A-Za-z-]+)?$`)
	exosBuild      = regexp.MustCompile(`^v\d+b\d+(?:-(patch[0-9A-Za-z-]+))?$`)
	iosXEVersion   = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[A-Za-z][0-9A-Za-z]*)?(?:\.[A-Za-z0-9]+)?$`)
	comwareFull    = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)*-R\d+(?:P\d+)?(?:H\d+)?$`)
	comwareRelease = regexp.MustCompile(`(?i)^R?(\d+(?:P\d+)?(?:H\d+)?),?$`)
	dataDomain     = regexp.MustCompile(`^(\d+(?:\.\d+)+)-\d+$`)
	sonicBuild     = regexp.MustCompile(`^(\d+(?:\.\d+)+)-R\d+$`)
	freebsdRelease = regexp.MustCompile(`(?i)-RELEASE(-p\d+)?$`)
)

// systemVersion returns the bare release of an operating system as its maker lists it, or empty if the raw string isn't
// a known release. Leading "v" is stripped when followed by a digit; what the device literally said stays in the clue
// and in the firmware fact.
func systemVersion(osKey, raw string) string {
	v := tidy(version, raw)
	if v == "" {
		return ""
	}
	if len(v) > 1 && v[0] == 'v' && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	switch osKey {
	case "hiveos":
		if hiveRelease.MatchString(v) {
			return v
		}
		return ""
	case "polycom-uc":
		if ucRelease.MatchString(v) {
			return v
		}
		return ""
	case "windows":
		return windowsRelease(v)
	case "arubaos-cx":
		if m := aosCXVersion.FindStringSubmatch(v); m != nil {
			return m[1]
		}
		if dottedVersion.MatchString(v) {
			return v
		}
		return ""
	case "pfsense", "freebsd":
		return freebsdRelease.ReplaceAllString(v, "$1")
	case "edgeos":
		if m := edgeOSVersion.FindStringSubmatch(v); m != nil {
			return m[1]
		}
		return ""
	case "exos":
		if exosVersion.MatchString(v) {
			return v
		}
		return ""
	case "ios-xe":
		if iosXEVersion.MatchString(v) {
			return v
		}
		return ""
	case "comware":
		if comwareFull.MatchString(v) {
			return v
		}
		return ""
	case "vrp":
		return ""
	case "dd-os": // the build behind it is in no notice
		return dataDomain.ReplaceAllString(v, "$1")
	case "sonicos": // SonicWall's notices count the builds of version 7 in another way: 7.0.1-5035, and not R1456
		return sonicBuild.ReplaceAllString(v, "$1")
	case "arubaos":
		if a, b, ok := strings.Cut(v, "-"); ok {
			if a == b && dottedVersion.MatchString(a) {
				return a
			}
			return ""
		}
		if dottedVersion.MatchString(v) {
			return v
		}
		return ""
	case "macos", "tvos", "ios", "ipados", "watchos", "apple", "proxmox":
		if appleVersion.MatchString(v) {
			return v
		}
		return ""
	case "debian", "raspbian":
		if digitsOnly.MatchString(v) {
			return v
		}
		return ""
	case "ubuntu":
		if m := ubuntuVersion.FindStringSubmatch(v); m != nil {
			return m[1]
		}
		return ""
	case "ironware":
		if m := ironVersion.FindStringSubmatch(v); m != nil {
			return m[1]
		}
		return ""
	case "unifi":
		if dottedVersion.MatchString(v) {
			return v
		}
		return ""
	case "esxi":
		if esxiVersion.MatchString(v) {
			return v
		}
		return ""
	default:
		return v
	}
}

// lessPrecise reports a prefix of whole at a release boundary, such as 15.3 in 15.3.1 or 10 in 10 22H2.
// The last digit matters too, so 15.3 is a different release from 15.30.
func lessPrecise(part, whole string) bool {
	rest, ok := strings.CutPrefix(whole, part)
	return ok && (strings.HasPrefix(rest, ".") || strings.HasPrefix(rest, " "))
}

// exosRelease puts an ExtremeXOS version together from the release and the build after it, which says how far it's patched:
// "30.9.8.7" and "30.9.8.7-patch1-2", or "15.9.8.7" and "v1598b7-patch1-9" for older ones. A build that nobody here knows
// gives nothing, because the release alone would pass for one without patches.
func exosRelease(release, build string) string {
	switch m := exosBuild.FindStringSubmatch(build); {
	case release == "":
		return ""
	case build == release, strings.HasPrefix(build, release+"-patch"):
		return build
	case m == nil:
		return ""
	case m[1] != "":
		return release + "-" + m[1]
	}
	return release
}

// unitVersion is a system's version by what a unit says that it runs. ExtremeXOS says in its description how far it's
// patched. If that can't be read there, a unit's release doesn't count without its patches either.
func unitVersion(osKey, software string) string {
	if osKey == "fortios" {
		if m := fortiUnit.FindStringSubmatch(software); m != nil {
			return m[1]
		}
	}
	if osKey == "exos" && !strings.Contains(software, "-patch") {
		return ""
	}
	return systemVersion(osKey, software)
}

// comwareVersion combines Comware's base version with its Release/Patch code (for example "9.8.765" and "4321P09" ->
// "9.8.765-R4321P09").
func comwareVersion(base, rel string) string {
	base = tidy(version, base)
	rel = tidy(version, rel)
	if base == "" {
		return ""
	}
	if m := comwareRelease.FindStringSubmatch(rel); m != nil {
		return base + "-R" + strings.ToUpper(m[1])
	}
	return ""
}
