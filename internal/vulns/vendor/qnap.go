package vendor

import (
	"regexp"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// qnapLetters are QNAP's systems, with the letter that each of them has in front of its versions.
var qnapLetters = map[cpe.Product]string{
	{Vendor: "qnap", Name: "qts"}: "", {Vendor: "qnap", Name: "quts_hero"}: "h", {Vendor: "qnap", Name: "qutscloud"}: "c",
}

var (
	// qnapText is how QNAP writes a version: "h5.2.6.3195 build 20250715", "5.2.x", "c5.x.x", and "QuTS hero h5.2.5.3138 build 20250519".
	qnapText = regexp.MustCompile(`^(?:qts |quts hero |qutscloud )?([hc]?)(\d{1,2}(?:\.\d{1,5})*)((?:\.[x*])*)(?: build (\d{8}))?$`)
	// qnapOnlyDay is a release with the day of the build in place of its number, as 4.2.6 has it.
	qnapOnlyDay = regexp.MustCompile(`^(\d+\.\d+\.\d+)\.(\d{8})$`)
)

// ofQNAP writes the versions of QNAP's systems like everybody else's, without the letter and without the day. "?" as the start is the
// beginning of the branch: that's what the NVD has made of all of those until the end of 2026.
func (v *Version) ofQNAP(p cpe.Product) *Version {
	letter, ok := qnapLetters[p]
	if !ok {
		return v
	}
	plainly := func(s string) string {
		m := qnapText.FindStringSubmatch(tidy(s))
		switch {
		case m == nil || m[1] != "" && m[1] != letter:
			return s
		case m[3] != "":
			return m[2] + ".x"
		case strings.Count(m[2], ".") == 2 && m[4] != "":
			return m[2] + "." + m[4]
		}
		return m[2]
	}
	out := *v
	out.Version, out.LessThan, out.LessThanOrEqual = plainly(v.Version), plainly(v.LessThan), plainly(v.LessThanOrEqual)
	if branch := p.Branch(out.LessThan); out.Version == "?" && branch != "" {
		out.Version = branch
	}
	return &out
}

// asQNAP writes the ends of a range as QNAP does.
func asQNAP(p cpe.Product, c match.Criterion) match.Criterion {
	letter, ok := qnapLetters[p]
	if !ok {
		return c
	}
	for _, s := range []*string{&c.StartIncluding, &c.StartExcluding, &c.EndIncluding, &c.EndExcluding} {
		if *s != "" {
			*s = letter + qnapOnlyDay.ReplaceAllString(*s, "$1-$2")
		}
	}
	return c
}
