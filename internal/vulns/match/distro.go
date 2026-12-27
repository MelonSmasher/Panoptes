package match

import (
	"slices"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// PackageFix is a distribution's verdict for one (release, source package, CVE).
type PackageFix struct {
	Status       string // "fixed", "open", "not_affected", "ignored"
	FixedVersion string
}

// PackageFixRow pairs a CVE ID with its verdict, for building PackageFixes.
type PackageFixRow struct {
	CVE          string
	Status       string
	FixedVersion string
}

// PackageFixes holds all known verdicts for one (distro, release, source package).
type PackageFixes struct {
	ByCVE map[string]PackageFix
	Epoch string // the highest epoch of all fixed versions in this release, e.g. "1"
	Stale bool   // true when the distro feed is older than 7 days
}

// BuildPackageFixes indexes one release's rows.
func BuildPackageFixes(rows []PackageFixRow, stale bool) PackageFixes {
	pf := PackageFixes{ByCVE: make(map[string]PackageFix, len(rows)), Stale: stale}
	for _, r := range rows {
		pf.ByCVE[r.CVE] = PackageFix{Status: r.Status, FixedVersion: r.FixedVersion}
		if r.Status == "fixed" {
			if e, _, _ := cpe.DPKGEpoch(r.FixedVersion); pf.Epoch == "" || cpe.CompareDPKG(e+":0", pf.Epoch+":0") > 0 {
				pf.Epoch = e
			}
		}
	}
	return pf
}

// DistroPackage returns the exact Debian/Ubuntu package parsed from this service's banner, if any.
func (s Software) DistroPackage() (cpe.DistroPackage, bool) {
	if s.distro.Package == "" {
		return cpe.DistroPackage{}, false
	}
	return s.distro, true
}

// ByDistro refines a match using distribution package repair data when the banner names an exact
// Debian or Ubuntu package revision.
//
// Never healthier than true: missing entries, versions with another epoch, ignored/postponed/undetermined entries,
// and unparsed banners leave the match unchanged (Possible). So does an old feed, but for versions that repair something:
// those stay what they are. Repaired and explicitly not-affected
// entries drop the match. Confirmed unpatched entries clear the Packaged caveat (becoming Likely
// if no other caveat remains); for an unfixed "open" entry, NVD's version range must also match.
func (s Software) ByDistro(m Match, cve string, fixes map[cpe.DistroKey]PackageFixes) (Match, bool) {
	if s.distro.Package == "" || len(fixes) == 0 {
		return m, true
	}
	have, err := cpe.Parse(m.CPE)
	if err != nil || have.Key().Canonical() != s.distro.Product() {
		return m, true
	}
	pf, ok := fixes[s.distro.DistroKey]
	if !ok {
		return m, true
	}
	fix, ok := pf.ByCVE[cve]
	if !ok {
		return m, true // missing entry never drops a match
	}
	if cve == terrapin && s.ssh.Terrapin == Open {
		return m, true // it has just shown that nothing prevents it, whatever its banner says
	}
	if pf.Stale && fix.Status != "fixed" {
		return m, true
	}
	switch fix.Status {
	case "not_affected":
		return Match{}, false
	case "fixed":
		// Debian has an entry from 2008 without an epoch, which says nothing about all the others. If there's a higher one than we know,
		// the banner could mean either.
		epoch, _, _ := cpe.DPKGEpoch(fix.FixedVersion)
		if pf.Epoch != s.distro.Epoch() || epoch != pf.Epoch || !cpe.ValidDPKGVersion(fix.FixedVersion) {
			return m, true
		}
		if cpe.CompareDPKG(epoch+":"+s.distro.Version, fix.FixedVersion) >= 0 {
			return Match{}, false
		}
		return clearPackaged(m), true
	case "open":
		// An open distro entry without a fix version only promotes to Likely when NVD's range matched it too.
		if (m.Source == NVD || m.Source == Both) && !hasVagueRange(m.Caveats) {
			return clearPackaged(m), true
		}
		return m, true
	default: // "ignored" or anything else stays Possible
		return m, true
	}
}

func clearPackaged(m Match) Match {
	if !slices.Contains(m.Caveats, Packaged) {
		return m
	}
	caveats := slices.DeleteFunc(slices.Clone(m.Caveats), func(c Caveat) bool { return c == Packaged })
	m.Caveats = caveats
	if len(m.Caveats) == 0 {
		m.Confidence = Likely
	}
	return m
}

func hasVagueRange(caveats []Caveat) bool {
	return slices.ContainsFunc(caveats, func(c Caveat) bool {
		return c == Unspecific || c == EveryVersion || c == Unrepaired
	})
}

// Repair returns the version of a distribution's package that has everything it has repaired by now, and which of these CVEs that ends.
// It's empty if there's nothing newer than what's there, or if that ends none of them.
func (pf PackageFixes) Repair(p cpe.DistroPackage, cves []string) (version string, ends []string) {
	running := p.Epoch() + ":" + p.Version
	repairs := func(f PackageFix) bool {
		epoch, _, _ := cpe.DPKGEpoch(f.FixedVersion)
		return f.Status == "fixed" && epoch == p.Epoch() && cpe.CompareDPKG(f.FixedVersion, running) > 0
	}
	for _, f := range pf.ByCVE {
		if repairs(f) && (version == "" || cpe.CompareDPKG(f.FixedVersion, version) > 0) {
			version = f.FixedVersion
		}
	}
	for _, cve := range cves {
		if repairs(pf.ByCVE[cve]) {
			ends = append(ends, cve)
		}
	}
	if pf.Epoch != p.Epoch() || len(ends) == 0 {
		return "", nil
	}
	return version, ends
}
