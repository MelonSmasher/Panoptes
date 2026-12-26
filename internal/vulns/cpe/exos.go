package cpe

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// EXOS is the system of Extreme's switches. Its maker calls it Switch Engine by now.
var EXOS = Product{"extremenetworks", "exos"}

// EXOSVersion is a version of EXOS, such as 30.7.1.1-patch1-9: the release 30.7.1, its build 1, and patch 9 of the
// line patch1.
type EXOSVersion struct {
	// Release are the first three numbers. The last one is 0 if there are only two.
	Release [3]int
	// Build is 0 if it isn't given. Each release has one, and those who write about a release often leave it out.
	Build int
	// Line and Patch are 0 without a patch. Two lines have repairs of their own.
	Line, Patch int
	// Suffix is what comes after the numbers, such as patch1-9, however it's joined to them. Odd says that it isn't a patch
	// like that, and that nobody can tell what's in it. Some are made for one customer or country: patch1cc-2, or p1-8.
	Suffix string
	Odd    bool
}

var (
	exosNumbers = regexp.MustCompile(`^(\d{1,9})\.(\d{1,9})(?:\.(\d{1,9}))?(?:\.(\d{1,9}))?(?:[-_ +]*([a-z].*))?$`)
	exosPatch   = regexp.MustCompile(`^patch(\d{1,9})-(\d{1,9})$`)
)

// ReadEXOS takes a version of EXOS apart.
func ReadEXOS(s string) (v EXOSVersion, ok bool) {
	m := exosNumbers.FindStringSubmatch(strings.ToLower(s))
	if m == nil {
		return v, false
	}
	n := func(s string) int { i, _ := strconv.Atoi(s); return i } // empty is 0
	v = EXOSVersion{Release: [3]int{n(m[1]), n(m[2]), n(m[3])}, Build: n(m[4]), Suffix: m[5]}
	if m[5] != "" {
		p := exosPatch.FindStringSubmatch(m[5])
		if v.Odd = p == nil; !v.Odd {
			v.Line, v.Patch = n(p[1]), n(p[2])
		}
	}
	return v, true
}

// parts puts the build last. The same patch is "33.1.100-patch1-9" in one place and "33.1.100.133-patch1-9" in another, and
// if the build came first, every patch of 33.1.100.133 would be newer than that.
func (v EXOSVersion) parts() []part {
	list := v.Release[:]
	if v.Release[2] == 0 {
		list = v.Release[:2] // 30.7.* are all that start with 30.7
	}
	if v.Line > 0 || v.Patch > 0 || v.Build > 0 {
		list = append(slices.Clone(v.Release[:]), v.Line, v.Patch, v.Build)
	}
	out := make([]part, len(list))
	for i, n := range list {
		out[i] = part{number, strings.TrimLeft(strconv.Itoa(n), "0")}
	}
	return out
}

// AnyPatch returns the versions that something can be if only its release and build are known.
func (v EXOSVersion) AnyPatch() Span {
	v.Line, v.Patch = 0, 0
	return Span{Version{trimZeros(v.parts())}, Version{append(EXOSVersion{Release: v.Release}.parts(), part{kind: endless})}}
}
