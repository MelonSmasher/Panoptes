package vendor

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

var (
	panOS   = cpe.Product{Vendor: "paloaltonetworks", Name: "pan-os"}
	junos   = cpe.Product{Vendor: "juniper", Name: "junos"}
	evolved = cpe.Product{Vendor: "juniper", Name: "junos_os_evolved"}
	eos     = cpe.Product{Vendor: "arista", Name: "eos"}
)

// numbering is how a maker counts who repairs releases one by one. PAN-OS 11.1.2-h16 is a repaired 11.1.2, and 11.1.3 can be
// older than that and open. So a CVE names a repair for each release, and the first one with all of them in it.
type numbering struct {
	// form has the two numbers of the branch, that of the release, and that of the repair.
	form *regexp.Regexp
	// name writes a release.
	name string
}

var numberings = map[cpe.Product]numbering{
	panOS:   {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4})(?:-h(\d{1,4}))?)?$`), "%d.%d.%d"},
	junos:   {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:r(\d{1,4})(?:-s(\d{1,4}))?(?:\.\d{1,4})?)?$`), "%d.%dr%d"},
	evolved: {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:r(\d{1,4})(?:-s(\d{1,4}))?(?:\.\d{1,4})?)?(?:-evo)?$`), "%d.%dr%d"},
}

// never is the end of a branch that gets no repair any more, such as Juniper's "22.2*".
var never = regexp.MustCompile(`^(\d{1,4}\.\d{1,4})\*(?:-evo)?$`)

// unsure are systems with CVEs that mostly need something to be switched on, or that hardly anybody else has looked into. The
// NVD doesn't pass on what has to be switched on, so nobody can tell from the version alone.
var unsure = []cpe.Product{panOS, junos, evolved, eos}

// release is a version of a system that's counted like that.
type release struct {
	branch       [2]int
	number, step int // 2 and 16 of 11.1.2-h16. Without a step, it's the release as it first came out.
	text         string
}

func (n numbering) read(s string) (r release, ok bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	m := n.form.FindStringSubmatch(s)
	if m == nil {
		return r, false
	}
	at := func(i int) int { v, _ := strconv.Atoi(m[i]); return v } // the form has let only short numbers through
	return release{[2]int{at(1), at(2)}, at(3), at(4), strings.TrimSuffix(s, "-evo")}, true
}

// releases returns the versions that one entry is about, if its maker repairs releases one by one. What counts as an end is as
// good as each other: some name the first repair there, some the last, and some all of them.
func (v *Version) releases(p cpe.Product, n numbering) ([]span, bool) {
	from, start := "", release{}
	if !nothing(v.Version) {
		var ok bool
		if start, ok = n.read(v.Version); !ok {
			return nil, false
		}
		from = start.text
	}
	if v.LessThanOrEqual != "" || v.LessThan == "" && (from == "" || len(v.Changes) > 0) {
		return nil, false
	}
	if v.LessThan == "" {
		return []span{{from: from, to: from}}, true
	}
	if m := never.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v.LessThan))); m != nil {
		end, ok := n.read(m[1])
		if !ok || from == "" || end.branch != start.branch || len(v.Changes) > 0 {
			return nil, false
		}
		return []span{{from: from, to: after(m[1]), toOpen: true, whole: true}}, true
	}
	ends := strings.Split(v.LessThan, ",")
	for _, c := range v.Changes {
		if !strings.EqualFold(c.Status, "unaffected") || !strings.EqualFold(v.Status, "affected") {
			return nil, false
		}
		ends = append(ends, c.At)
	}
	var repairs []release
	for _, end := range ends {
		r, ok := n.read(strings.TrimLeft(end, " <"))
		if !ok || len(repairs) > 0 && r.branch != repairs[0].branch {
			return nil, false
		}
		repairs = append(repairs, r)
	}
	compare := func(a, b string) int { return cpe.ParseVersion(p, a).Compare(cpe.ParseVersion(p, b)) }
	slices.SortFunc(repairs, func(a, b release) int { return compare(a.text, b.text) })
	var list []span
	for _, r := range repairs {
		if from != "" && compare(r.text, from) < 0 {
			continue
		}
		if from == "" || compare(r.text, from) > 0 {
			list = append(list, span{from: from, to: r.text, toOpen: true})
		}
		if r.step == 0 {
			break // all that came after it have the repair
		}
		from = fmt.Sprintf(n.name, r.branch[0], r.branch[1], r.number+1)
	}
	return list, len(list) > 0
}
