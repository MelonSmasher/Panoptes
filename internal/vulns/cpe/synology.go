package cpe

import (
	"regexp"
	"slices"
)

// Synology's systems say their release, the build, and the number of an update: 7.2.1-69057-2.
var (
	dsm      = Product{"synology", "diskstation_manager"}
	srm      = Product{"synology", "router_manager"}
	bsm      = Product{"synology", "beestation_os"}
	synology = []Product{dsm, srm, bsm}
)

// synologyVersion is one of them with its build. The NVD writes "update_2" for the update, and has the build of BeeStation OS there.
var synologyVersion = regexp.MustCompile(`^(\d{1,3}\.\d{1,3})(\.\d{1,3})?-(\d{4,6})(?:-(?:update[-_ ]?)?(\d{1,3}))?$`)

// synologyBuild takes such a version apart. The third number of a release isn't there if it's 0.
func (p Product) synologyBuild(version string) (release, third, build, update string, ok bool) {
	if !slices.Contains(synology, p.Canonical()) {
		return "", "", "", "", false
	}
	m := synologyVersion.FindStringSubmatch(version)
	if m == nil {
		return "", "", "", "", false
	}
	return m[1], m[2], m[3], m[4], true
}

// HasBuild reports whether it's a version of one of Synology's systems with its build. Such a one can be compared.
func (p Product) HasBuild(version string) bool {
	_, _, _, _, ok := p.synologyBuild(version)
	return ok
}
