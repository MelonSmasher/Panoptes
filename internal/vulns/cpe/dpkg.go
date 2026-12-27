package cpe

import (
	"cmp"
	"regexp"
	"strings"
)

// DistroKey identifies a source package in a distribution release.
type DistroKey struct {
	Distro  string // "debian" or "ubuntu"
	Release string // e.g. "bookworm", "noble"
	Package string // source package name, e.g. "openssh"
}

// DistroPackage is an exact distribution package version parsed from a service banner.
// Version carries no epoch (SSH banners strip the epoch).
type DistroPackage struct {
	DistroKey
	Version string // e.g. "9.6p1-3ubuntu13.5" or "9.2p1-2+deb12u3"
}

// Name returns what people call the distribution.
func (k DistroKey) Name() string {
	return map[string]string{"debian": "Debian", "ubuntu": "Ubuntu"}[k.Distro]
}

// Epoch is the one that the package has. Banners leave it out.
func (k DistroKey) Epoch() string {
	if k.Package == "openssh" {
		return "1"
	}
	return ""
}

// Product returns the canonical NVD product that this source package corresponds to.
func (k DistroKey) Product() Product {
	switch k.Package {
	case "openssh":
		return Product{Vendor: "openbsd", Name: "openssh"}
	}
	return Product{}
}

// CompareDPKG compares two Debian/Ubuntu package versions according to Debian Policy 5.6.12
// ([epoch:]upstream_version[-debian_revision]). It returns -1, 0, or +1.
func CompareDPKG(a, b string) int {
	ae, au, ar := splitDPKG(a)
	be, bu, br := splitDPKG(b)
	if d := compareDigits(ae, be); d != 0 {
		return d
	}
	if d := compareDPKGPart(au, bu); d != 0 {
		return d
	}
	return compareDPKGPart(ar, br)
}

// DPKGEpoch splits an optional leading epoch ("1:") from a dpkg version string.
func DPKGEpoch(v string) (epoch, rest string, has bool) {
	if e, r, ok := strings.Cut(v, ":"); ok && e != "" && isASCIIAllDigits(e) {
		return trimLeadingZeros(e), r, true
	}
	return "0", v, false
}

var validDPKG = regexp.MustCompile(`^(?:[0-9]+:)?[0-9][0-9A-Za-z.+:~-]*$`)

// ValidDPKGVersion reports whether v is a syntactically valid dpkg version string.
func ValidDPKGVersion(v string) bool {
	return len(v) > 0 && len(v) <= 128 && validDPKG.MatchString(v)
}

func splitDPKG(v string) (epoch, upstream, rev string) {
	epoch, rest, _ := DPKGEpoch(v)
	if i := strings.LastIndexByte(rest, '-'); i >= 0 {
		return epoch, rest[:i], rest[i+1:]
	}
	return epoch, rest, ""
}

func compareDPKGPart(a, b string) int {
	ia, ib := 0, 0
	for ia < len(a) || ib < len(b) {
		// 1. Compare initial non-digit runs character by character.
		for (ia < len(a) && !isDigit(a[ia])) || (ib < len(b) && !isDigit(b[ib])) {
			var ca, cb byte
			if ia < len(a) && !isDigit(a[ia]) {
				ca = a[ia]
				ia++
			}
			if ib < len(b) && !isDigit(b[ib]) {
				cb = b[ib]
				ib++
			}
			if d := cmp.Compare(dpkgOrder(ca), dpkgOrder(cb)); d != 0 {
				return d
			}
		}
		// 2. Compare initial digit runs numerically (empty run counts as zero).
		sa := ia
		for ia < len(a) && isDigit(a[ia]) {
			ia++
		}
		sb := ib
		for ib < len(b) && isDigit(b[ib]) {
			ib++
		}
		if d := compareDigits(a[sa:ia], b[sb:ib]); d != 0 {
			return d
		}
	}
	return 0
}

// dpkgOrder matches lib/dpkg/version.c:order().
// '~' sorts before everything including end-of-string (0); ASCII letters sort before non-letters.
func dpkgOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c == 0:
		return 0
	case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return int(c)
	default:
		return int(c) + 256
	}
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isASCIIAllDigits(s string) bool {
	for i := range len(s) {
		if !isDigit(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

func trimLeadingZeros(s string) string {
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

func compareDigits(a, b string) int {
	a, b = trimLeadingZeros(a), trimLeadingZeros(b)
	if d := cmp.Compare(len(a), len(b)); d != 0 {
		return d
	}
	return strings.Compare(a, b)
}

var (
	// sshDistroBanner matches exact Debian or Ubuntu OpenSSH greeting lines.
	// Deliberately excludes '~' (backports), Raspbian, extra addenda, and non-standard tokens.
	sshDistroBanner = regexp.MustCompile(`^SSH-2\.0-OpenSSH_([0-9]+\.[0-9]+p[0-9]+) (Debian|Ubuntu)-([0-9A-Za-z.+]+)$`)

	// debianSecurityRev matches an explicit Debian security-update revision (+debNuM),
	// rejecting release-day builds (e.g. "2"), backports, and custom suffixes.
	debianSecurityRev = regexp.MustCompile(`^[0-9]+\+deb([0-9]+)u[0-9]+$`)

	// debianOpenSSH has what each release's sshd says and what the package is called. They aren't always the same: OpenSSH 10.0p1 says
	// that it's 10.0p2, and with that every server with Debian 13 would be newer than all repairs. If a release has another version than the one
	// here, somebody else has built it, and nobody knows what's in it.
	debianOpenSSH = map[string]struct{ release, says, upstream string }{
		"12": {"bookworm", "9.2p1", "9.2p1"},
		"13": {"trixie", "10.0p2", "10.0p1"},
	}

	// ubuntuOpenSSH maps exact LTS (upstream, security-update revision) pairs to their release codename.
	// Each pattern requires a point update (".N") so release-day builds (e.g. "3ubuntu13") stay unknown,
	// and rejects FIPS ("+Fips", ".fips."), backports ("~"), and interim builds.
	ubuntuOpenSSH = []struct {
		upstream string
		release  string
		rev      *regexp.Regexp
	}{
		{"7.6p1", "bionic", regexp.MustCompile(`^4ubuntu0\.[0-9]+(?:\+esm[0-9]+)?$`)},
		{"8.2p1", "focal", regexp.MustCompile(`^4ubuntu0\.[0-9]+(?:\+esm[0-9]+)?$`)},
		{"8.9p1", "jammy", regexp.MustCompile(`^3ubuntu0\.[0-9]+(?:\+esm[0-9]+)?$`)},
		{"9.6p1", "noble", regexp.MustCompile(`^3ubuntu13\.[0-9]+(?:\+esm[0-9]+)?$`)},
		{"10.2p1", "resolute", regexp.MustCompile(`^2ubuntu3\.[0-9]+(?:\+esm[0-9]+)?$`)},
	}
)

// ParseDistroBanner extracts an exact Debian or Ubuntu package version from a service banner.
// Release-day builds, backports, FIPS, Raspbian, and anything ambiguous return ok=false.
func ParseDistroBanner(banner string) (DistroPackage, bool) {
	line, _, _ := strings.Cut(banner, "\n")
	line = strings.TrimSpace(line)
	m := sshDistroBanner.FindStringSubmatch(line)
	if m == nil {
		return DistroPackage{}, false
	}
	upstream, vendor, rev := m[1], m[2], m[3]
	switch vendor {
	case "Debian":
		dm := debianSecurityRev.FindStringSubmatch(rev)
		if dm == nil {
			return DistroPackage{}, false
		}
		rel, ok := debianOpenSSH[dm[1]]
		if !ok || rel.says != upstream {
			return DistroPackage{}, false
		}
		return DistroPackage{
			DistroKey: DistroKey{Distro: "debian", Release: rel.release, Package: "openssh"},
			Version:   rel.upstream + "-" + rev,
		}, true
	case "Ubuntu":
		for _, u := range ubuntuOpenSSH {
			if u.upstream == upstream && u.rev.MatchString(rev) {
				return DistroPackage{
					DistroKey: DistroKey{Distro: "ubuntu", Release: u.release, Package: "openssh"},
					Version:   upstream + "-" + rev,
				}, true
			}
		}
	}
	return DistroPackage{}, false
}
