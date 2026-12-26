package cpe

import (
	"regexp"
	"strconv"
	"strings"
)

// ESXi is VMware's hypervisor. Its maker calls it ESX again since 9.0, and the NVD doesn't.
var ESXi = Product{"vmware", "esxi"}

// ESXiVersion is a version of ESXi with its build, such as 8.0.3-24585383. That's one of update 3 of 8.0.
type ESXiVersion struct {
	// Release is 8.0, and Update the number after that.
	Release string
	Update  int
	// Build is 0 if it isn't given. Builds are numbered by time, across all releases.
	Build int
	// Text is how it's written here: the numbers, and the build behind them.
	Text string
}

var (
	// esxiNumbers is what a host says of itself, and VMware's way since 9.0: ESXi-9.1.2.0-25946735. In 2020, it was
	// ESXi_7.0.1-0.0.16850804 for a while.
	esxiNumbers = regexp.MustCompile(`^(?:esxi[-_])?((\d{1,2}\.\d{1,2})(?:\.(\d{1,3}))?(?:\.\d{1,4})?)(?:-(?:build-|\d{1,2}\.\d{1,3}\.)?(\d{5,9}))?$`)
	// esxiName is the way between those: ESXi80U3d-24585383, and ESXi80a-20842819. An "s" before the letter is for a release that only
	// repairs vulnerabilities.
	esxiName = regexp.MustCompile(`^esxi(\d)(\d)(?:u(\d)[a-z]{0,2}|[a-z]{1,2})?-(\d{7,9})$`)
)

// ReadESXi takes a version of ESXi apart, as a host says it or as VMware writes about it.
func ReadESXi(s string) (v ESXiVersion, ok bool) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".x.x") // 9.1.x.x is all of 9.1
	n := func(s string) int { i, _ := strconv.Atoi(s); return i }         // empty is 0
	if m := esxiName.FindStringSubmatch(s); m != nil {
		v = ESXiVersion{Release: m[1] + "." + m[2], Update: n(m[3]), Build: n(m[4])}
		return v.written(), true
	}
	m := esxiNumbers.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	v = ESXiVersion{Release: m[2], Update: n(m[3]), Build: n(m[4]), Text: m[1]}
	if v.Build > 0 {
		v.Text += "-" + strconv.Itoa(v.Build)
	}
	return v, true
}

// written fills in the text.
func (v ESXiVersion) written() ESXiVersion {
	v.Text = v.Release + "." + strconv.Itoa(v.Update)
	if v.Build > 0 {
		v.Text += "-" + strconv.Itoa(v.Build)
	}
	return v
}

// With returns the version with this update and build in the same release.
func (v ESXiVersion) With(update, build int) ESXiVersion {
	v.Update, v.Build = update, build
	return v.written()
}

// Numbered reports whether each release has a number of its own, such as 9.0.2.0100. That's so since 9.0. Before, there's Update 3d.
func (v ESXiVersion) Numbered() bool {
	major, _, _ := strings.Cut(v.Release, ".")
	n, _ := strconv.Atoi(major)
	return n >= 9
}

// Line is what gets repairs of its own within a release. That's the update in 7.0 and 8.0. In all others, a build has what came
// before it.
func (v ESXiVersion) Line() int {
	if v.Release == "7.0" || v.Release == "8.0" {
		return v.Update
	}
	return 0
}

// parts is for a version with its build. It leaves out the update: whichever it's of, the higher build is newer.
func (v ESXiVersion) parts() []part {
	var out []part
	for n := range strings.SplitSeq(v.Release, ".") {
		out = append(out, part{number, strings.TrimLeft(n, "0")})
	}
	return append(out, part{number, strconv.Itoa(v.Build)})
}
