package match

import (
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// exosOf returns the version of EXOS that a name has.
func exosOf(n cpe.Name) (cpe.EXOSVersion, bool) {
	s := n.Version
	if specific(n.Update) {
		s += "-" + n.Update
	}
	return cpe.ReadEXOS(s)
}

// exosWithin reports whether a version of EXOS overlaps a range, and whether it's inside altogether. A patch only counts
// next to a bound of the same release: whatever the patches of 30.7.1 repair, all of them come before 30.7.2.
func exosWithin(have cpe.Name, c Criterion, from, to *cpe.Version, add func(Caveat)) (some, all bool) {
	span := have.Span()
	mine, ok := exosOf(have)
	if !ok {
		return span.Within(from, to, c.StartIncluding == "", c.EndIncluding == "")
	}
	for _, s := range []string{c.StartIncluding, c.StartExcluding, c.EndIncluding, c.EndExcluding} {
		if b, ok := cpe.ReadEXOS(s); ok && b.Release == mine.Release && b.Line > 0 && mine.Line > 0 && b.Line != mine.Line {
			// Nobody says which patch of this line has what's in that one's.
			if some, all = mine.AnyPatch().Within(from, to, c.StartIncluding == "", c.EndIncluding == ""); some && !all {
				add(Branches)
			}
			return some, some
		}
	}
	some, all = span.Within(from, to, c.StartIncluding == "", c.EndIncluding == "")
	if mine.Odd && some && !all {
		add(Update)
		return true, true
	}
	last, ok := cpe.ReadEXOS(c.EndIncluding)
	if some || !ok || last.Release != mine.Release || last.Build > 0 && mine.Build > 0 && last.Build != mine.Build {
		return some, all
	}
	// Up to 22.6.1, and this is 22.6.1.4: that's the same one.
	same := last.Line == mine.Line && last.Patch == mine.Patch && last.Odd == mine.Odd
	if !same && (last.Line > 0 || last.Odd) {
		return false, false
	}
	if some, _ = span.Within(from, nil, c.StartIncluding == "", false); some && !same {
		add(Update) // some mean its patches to be in there, and some don't
	}
	return some, some
}

// sameLine reports whether a criterion only names the line that a version of EXOS is of, such as 15.7, and no other one of the
// node says more about that line. Then nobody knows whether it means 15.7.4, too. Where the NVD has 16.2 next to 16.2.2, it
// means the first release.
func sameLine(have, want cpe.Name, node []Criterion) bool {
	mine, ok := exosOf(have)
	theirs, ok2 := exosOf(want)
	line := func(v cpe.EXOSVersion) [2]int { return [2]int{v.Release[0], v.Release[1]} }
	if !ok || !ok2 || line(mine) != line(theirs) || theirs.Release[2] != 0 || specific(want.Update) {
		return false
	}
	return !slices.ContainsFunc(node, func(c Criterion) bool {
		other, err := cpe.Parse(c.Criteria)
		if err != nil || other.Key().Canonical() != cpe.EXOS {
			return false
		}
		v, ok := exosOf(other)
		return ok && line(v) == line(mine) && v.Release[2] != 0
	})
}

// sameEXOS compares with a criterion that's for one version of EXOS. The NVD leaves out the build, and says 22.4 for the
// first release of that line, which is 22.4.1.
func sameEXOS(have, want cpe.Name) bool {
	mine, ok := exosOf(have)
	theirs, ok2 := exosOf(want)
	if !ok || !ok2 {
		return false
	}
	if theirs.Release[2] == 0 {
		theirs.Release[2] = 1
	}
	if mine.Release != theirs.Release || theirs.Build > 0 && mine.Build > 0 && theirs.Build != mine.Build {
		return false
	}
	switch {
	case specific(want.Update):
		return want.Update == have.Update
	case want.Update == cpe.NA:
		return !specific(have.Update)
	}
	return true
}

// sameRelease reports whether a version of EXOS is the one that a record names as the last one that has it. Records leave out the
// build, and mostly the patch as well: 31.7.1 is also 31.7.1.4-patch1-50.
func sameRelease(have cpe.Name, last string) bool {
	if have.Key().Canonical() != cpe.EXOS {
		return false
	}
	mine, ok := exosOf(have)
	v, ok2 := cpe.ReadEXOS(last)
	return ok && ok2 && !v.Odd && v.Release[2] > 0 && v.Release == mine.Release && (v.Build == 0 || v.Build == mine.Build) &&
		(v.Line == 0 || v.Line == mine.Line && v.Patch == mine.Patch)
}

// whole writes out a version that a record names. The NVD says 22.4 for the first release of that line, which is 22.4.1.
func whole(p cpe.Product, version string) string {
	if _, ok := cpe.ReadEXOS(version); ok && p.Canonical() == cpe.EXOS && strings.Count(version, ".") == 1 {
		return version + ".1"
	}
	return version
}
