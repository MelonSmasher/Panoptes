package vendor

import (
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// The fields of a range are for one version each, and many write a few words into them. These are the
// wordings that can't mean anything else: where the NVD ends a range at the same version, it agrees in 97 of 100 CVEs or more
// on whether that one is affected. "1.2 or later" as the last affected version isn't among them, and neither are "up to 1.2"
// and "through 1.2": by the NVD, one in five who write that means the repaired one.
var (
	// repairedFrom and orLater are the version that repaired it, in place of the first one that isn't affected:
	// "7.30.10.50 or later".
	repairedFrom = regexp.MustCompile(`^(?:upgrade to )?(?:version )?(\S+)$`)
	orLater      = regexp.MustCompile(` (?:or|and) (?:later?|above|newer|higher)\.?$`)
	// earlier is everything before a version.
	earlier = regexp.MustCompile(`^(?:all )?(?:versions? )?(?:prior to|before|below) (?:version )?(\S+)$`)
	// andEarlier and including are everything up to a version, and that one too.
	andEarlier = regexp.MustCompile(`^(?:all )?(?:versions? )?(\S+) (?:and|or) (?:prior|earlier|below|older|lower|previous)(?: versions?| releases?)?$`)
	including  = regexp.MustCompile(`^(?:all )?(?:versions? )?(?:through|up to) and including (?:version )?(\S+)$`)
	atMost     = regexp.MustCompile(`^<= ?(\S+)$`)
	// fromTo and fromBefore have both ends. The first one can be a branch: "8.4.x before 8.4.5".
	fromTo     = regexp.MustCompile(`^(?:from )?(?:versions? )?(\S+) (?:to|through) (\S+)$`)
	fromBefore = regexp.MustCompile(`^(?:from |all )?(?:versions? )?(\S+) (?:versions )?(?:prior to|before|below) (\S+)$`)
	// several are the repaired versions of several branches: "1.43.7, 1.44.4, 1.45.2".
	several = regexp.MustCompile(`, ?(?:and |or )?| (?:and|or) `)
)

// nodeJS has every branch that has ended as affected, "4.*" and all the others, whether anybody has looked into it or not. The NVD
// says that they aren't in six of ten cases.
var nodeJS = cpe.Product{Vendor: "nodejs", Name: "node.js"}

// tidy makes texts that only differ in capitals and spaces the same.
func tidy(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }

// first returns the version in the text, if one of the wordings fits.
func first(p cpe.Product, text string, wordings ...*regexp.Regexp) (string, bool) {
	for _, w := range wordings {
		if m := w.FindStringSubmatch(text); m != nil {
			return certain(p, m[1])
		}
	}
	return "", false
}

// certain is plain, without the ways to say nothing: "0 and earlier" is no version.
func certain(p cpe.Product, s string) (string, bool) {
	one, ok := plain(p, s)
	return one, ok && !nothing(one)
}

// start returns the first version of a range from its own field.
func (v *Version) start(p cpe.Product) (string, bool) {
	text := tidy(v.Version)
	if nothing(text) || text == "all versions" {
		return "", true
	}
	if from, ok := plain(p, text); ok {
		return from, true
	}
	if m := branch.FindStringSubmatch(text); m != nil {
		return m[1], true
	}
	if v.LessThan == "" {
		return "", false
	}
	// Some repeat the end there, or say which versions they've looked at. The field for the end has the repaired one.
	if to, ok := first(p, text, earlier); ok {
		end, ok := v.end(p, "")
		return "", ok && end.to == to
	}
	if m := fromTo.FindStringSubmatch(text); m != nil {
		return certain(p, m[1])
	}
	return "", false
}

// end returns the end of a range that starts with from. The range has no end if the field has a "*".
func (v *Version) end(p cpe.Product, from string) (span, bool) {
	s := span{from: from, toOpen: v.LessThan != ""}
	text := tidy(v.LessThan + v.LessThanOrEqual)
	if text == "*" {
		return s, true
	}
	var ok bool
	if s.to, ok = plain(p, text); ok {
		return s, true
	}
	if m := branch.FindStringSubmatch(text); m != nil && (!s.toOpen || strings.HasSuffix(text, "*")) && p != nodeJS {
		// By the rules of the CVE program, a "*" is a number after all others, so "4.*" is the end of the branch. "Before 4.x"
		// can also mean its beginning.
		s.to, s.toOpen = after(m[1]), true
		s.whole = from != "" && cpe.ParseVersion(p, from).Compare(cpe.ParseVersion(p, m[1])) >= 0
		return s, true
	}
	if s.toOpen {
		s.to, ok = first(p, orLater.ReplaceAllString(text, ""), repairedFrom, earlier)
	} else {
		s.to, ok = first(p, text, atMost, andEarlier, including)
	}
	return s, ok
}

// fixes returns the repaired versions if there are several where one belongs. Only the newer form of the records means them for
// sure. In older ones, it can be a list of what's affected.
func (v *Version) fixes(p cpe.Product) (list []Change) {
	for _, one := range several.Split(orLater.ReplaceAllString(tidy(v.LessThan), ""), -1) {
		one, ok := certain(p, one)
		if !ok {
			return nil
		}
		list = append(list, Change{At: one, Status: "unaffected"})
	}
	if len(list) < 2 {
		return nil
	}
	return list
}

// said reads an entry that has all of a range in one text, in words.
func (v *Version) said(p cpe.Product) (s span, ok bool) {
	text := tidy(v.Version)
	if s.to, ok = first(p, text, andEarlier, including); ok {
		return s, true
	}
	if s.to, ok = first(p, text, earlier); ok {
		s.toOpen = true
		return s, true
	}
	for _, w := range []*regexp.Regexp{fromTo, fromBefore} {
		m := w.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		if b := branch.FindStringSubmatch(m[1]); b != nil {
			m[1] = b[1]
		}
		var ok2 bool
		s.from, ok = certain(p, m[1])
		s.to, ok2 = certain(p, m[2])
		s.toOpen = w == fromBefore
		return s, ok && ok2
	}
	return span{}, false
}

// Unclear returns how many versions and ranges of software on the list somebody calls affected in a way that Read can't make
// anything of. Commits don't count, because no software says which one it is.
func Unclear(statements []Statement) (n int) {
	for _, s := range statements {
		p, ok := s.about()
		if !ok {
			continue
		}
		for _, v := range s.Versions {
			if !strings.EqualFold(v.Status, "affected") || v.Version == Commit || slices.Contains(notVersions, strings.ToLower(v.Type)) {
				continue
			}
			if spans, ok := v.spans(p, s.structured()); !ok && len(spans) == 0 {
				n++
			}
		}
	}
	return n
}
