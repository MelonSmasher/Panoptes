package vendor

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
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
	// beside has lines that go on by themselves, such as Junos 25.2X100-D35: the branch with a third number, and that of the release.
	beside *regexp.Regexp
	// name writes a release, and step what comes in front of the number of a repair.
	name, step string
}

var besideJunos = regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})x(\d{1,4})(?:-d(\d{1,4})(?:-s(\d{1,4}))?(?:\.\d{1,4})?)?(?:-evo)?$`)

// oneBuild has the number of a build at the end.
var oneBuild = regexp.MustCompile(`[a-z]\d+\.\d+$`)

var numberings = map[cpe.Product]numbering{
	panOS:   {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4})(?:-h(\d{1,4}))?)?$`), nil, "%d.%d.%d", "-h"},
	junos:   {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:r(\d{1,4})(?:-s(\d{1,4}))?(?:\.\d{1,4})?)?$`), besideJunos, "%d.%dr%d", "-s"},
	evolved: {regexp.MustCompile(`^(\d{1,4})\.(\d{1,4})(?:r(\d{1,4})(?:-s(\d{1,4}))?(?:\.\d{1,4})?)?(?:-evo)?$`), besideJunos, "%d.%dr%d", "-s"},
}

// never is the end of a branch that gets no repair any more, such as Juniper's "22.2*".
var never = regexp.MustCompile(`^(\d{1,4}\.\d{1,4}(?:x\d{1,4})?)(?:-evo)?\*(?:-evo)?$`)

var (
	// inBranch finds a branch in a text that can't be read otherwise: "12.1X46 prior to 12.1X46-D55", or 21.2R3-8S. "21.*" is all of 21.
	inBranch = regexp.MustCompile(`(?:^|[^\d.])(\d{1,2}(?:\.\d{1,2}(?:x\d{1,4})?|\.\*))`)
	// startsThere is a text that begins with the first version that it's about. "21.4R3 and earlier" doesn't.
	startsThere = regexp.MustCompile(`^\d[\w.*-]*(?:(?:[\s,;/]+|\s+(?:and|or|to|through|(?:versions? )?(?:prior to|before))\s+)\d[\w.*-]*)*[\s,;]*$`)
	// noStart is what some write in front of the end: "all versions prior to".
	noStart = regexp.MustCompile(`(?i)^(?:all )?versions? (?:prior to|before)$`)
	allOf   = regexp.MustCompile(`(?i)(?:\.\*| all)$`)
	// goesOn is a text without an end.
	goesOn = regexp.MustCompile(`\b(?:later|newer|above|higher|onwards?)\b|(?:^|\s)\*(?:$|\s)`)
)

// unsure are systems with CVEs that mostly need something to be switched on, or that hardly anybody else has looked into. The
// NVD doesn't pass on what has to be switched on, so nobody can tell from the version alone.
var unsure = []cpe.Product{panOS, junos, evolved, eos}

// release is a version of a system that's counted like that.
type release struct {
	branch       [3]int // the third one is that of a line beside the others
	whole        bool   // it's only the name of the branch
	number, step int    // 2 and 16 of 11.1.2-h16. Without a step, it's the release as it first came out.
	text         string
	build        bool // it's only one build of that: 23.2R2-S7.6
}

func (n numbering) read(s string) (r release, ok bool) {
	s = strings.Replace(strings.ToLower(strings.TrimSpace(s)), "-r", "r", 1) // 21.4-R3
	m := n.form.FindStringSubmatch(s)
	at := func(i int) int { v, _ := strconv.Atoi(m[i]); return v } // the form has let only short numbers through
	s = strings.TrimSuffix(s, "-evo")
	if m != nil {
		return release{[3]int{at(1), at(2)}, m[3] == "", at(3), at(4), s, oneBuild.MatchString(s)}, true
	}
	if n.beside != nil {
		if m = n.beside.FindStringSubmatch(s); m != nil {
			return release{[3]int{at(1), at(2), at(3)}, m[4] == "", at(4), at(5), s, oneBuild.MatchString(s)}, true
		}
	}
	return r, false
}

// name is that of its branch.
func (r release) name() string {
	if r.branch[2] > 0 {
		return fmt.Sprintf("%d.%dx%d", r.branch[0], r.branch[1], r.branch[2])
	}
	return fmt.Sprintf("%d.%d", r.branch[0], r.branch[1])
}

// between keeps ranges that nobody could read for certain out of what the others say. "21.4 before *" ends where the next one of them begins,
// but a line beside the others is no next one. And what another entry says is repaired is, if this one doesn't name that branch.
func between(p cpe.Product, guesses, known []span) (out []span) {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	n := numberings[p]
	beside := func(version string) bool { r, _ := n.read(version); return r.branch[2] > 0 }
	for _, g := range guesses {
		var fine []span
		open := g.to == "" && !g.later
		for _, a := range known {
			if open && a.from != "" && beside(a.from) == beside(g.from) && at(a.from).Compare(at(g.from)) > 0 && (g.to == "" || at(a.from).Compare(at(g.to)) < 0) {
				g.to, g.toOpen = a.from, true
			}
			r, ok := n.read(a.to)
			if !ok || !a.toOpen || a.whole || strings.Contains(g.names, " "+r.name()+" ") {
				continue
			}
			end := after(r.name())
			if r.step > 0 {
				end = n.write(r, r.number+1) // 11.1.2-h1 repairs 11.1.2, and nobody has said that of 11.1.3
			}
			fine = append(fine, span{from: a.to, to: end, toOpen: true})
			if a.since != "" {
				fine = append(fine, span{from: a.since, to: after(r.name()), toOpen: true})
			}
		}
		out = append(out, without(p, []span{g}, fine)...)
	}
	return out
}

// oneBranch reports whether a range begins and ends in the same branch.
func oneBranch(p cpe.Product, a span) bool {
	n, ok := numberings[p]
	if !ok {
		return false
	}
	from, ok := n.read(a.from)
	to, ok2 := n.read(a.to)
	return ok && ok2 && from.branch == to.branch
}

// write returns a release of the same branch, without the repairs of it.
func (n numbering) write(r release, number int) string {
	if r.branch[2] > 0 {
		return fmt.Sprintf("%d.%dx%d-d%d", r.branch[0], r.branch[1], r.branch[2], number)
	}
	return fmt.Sprintf(n.name, r.branch[0], r.branch[1], number)
}

// next returns what can come first after a version, whichever build of it that is. If the version is a build, the next one is any later one,
// and open says that it isn't in there itself.
func (n numbering) next(version string) (from string, open bool) {
	if r, ok := n.read(version); ok && !r.whole && !r.build {
		return n.write(r, r.number) + n.step + strconv.Itoa(r.step+1), false
	}
	return version, true
}

// somewhere is for an entry that can't be read, if it names a branch. Something in there is affected, or before it, if there's no start. So
// nobody who has it may look healthy.
func (v *Version) somewhere(p cpe.Product) ([]span, bool) {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	said, end := strings.ToLower(strings.TrimSpace(v.Version)), strings.ToLower(v.LessThan+" "+v.LessThanOrEqual)
	on := goesOn.MatchString(said) || goesOn.MatchString(end)
	from, to := "", ""
	if startsThere.MatchString(said) || on {
		// "12.1.0 before 11.2.8" can mean either of them. Without a branch in front, nobody knows where it starts.
		if inBranch.MatchString(said) {
			for _, m := range inBranch.FindAllStringSubmatch(said+" "+end, -1) {
				b, all := strings.CutSuffix(m[1], ".*") // at the end, "21.*" says nothing about the start
				if from == "" || !all && at(b).Compare(at(from)) < 0 {
					from = b
				}
			}
		}
	}
	for _, m := range inBranch.FindAllStringSubmatch(said+" "+end, -1) {
		if b := after(strings.TrimSuffix(m[1], ".*")); to == "" || at(b).Compare(at(to)) > 0 {
			to = b
		}
	}
	if to == "" {
		return nil, false
	}
	s := span{from: from, to: to, toOpen: true, whole: true, unclear: true, guess: true, names: " "}
	for _, m := range inBranch.FindAllStringSubmatch(said+" "+end, -1) {
		s.names += m[1] + " "
	}
	if on && from != "" {
		s.to, s.toOpen, s.later = "", false, goesOn.MatchString(said)
	}
	return s.sane(p)
}

// releases returns the versions that one entry is about, if its maker repairs releases one by one. What counts as an end is as
// good as each other: some name the first repair there, some the last, and some all of them.
func (v *Version) releases(p cpe.Product, n numbering) ([]span, bool) {
	list, ok := v.readReleases(p, n)
	if !ok && len(list) == 0 && strings.EqualFold(v.Status, "affected") {
		list, _ = v.somewhere(p)
	}
	return list, ok
}

func (v *Version) readReleases(p cpe.Product, n numbering) ([]span, bool) {
	from, start := "", release{}
	fine := strings.EqualFold(v.Status, "unaffected")
	if !nothing(v.Version) && !noStart.MatchString(strings.TrimSpace(v.Version)) {
		version := strings.TrimSpace(v.Version)
		if v.LessThan == "" && v.LessThanOrEqual == "" {
			version = allOf.ReplaceAllString(version, "") // Palo Alto Networks writes "8.1.*" or "8.1 All" for all of 8.1
		}
		var ok bool
		if start, ok = n.read(version); !ok {
			return nil, false
		}
		from = start.text
	}
	branch := "" // all of it
	if m := never.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v.LessThan))); m != nil {
		branch = m[1]
	} else if from != "" && strings.EqualFold(strings.TrimSpace(v.LessThan+v.LessThanOrEqual), "all") {
		branch = start.name()
	}
	if last, ok := n.read(v.LessThanOrEqual); fine && ok && !last.whole && v.LessThan == "" && len(v.Changes) == 0 {
		return span{from: from, to: last.text}.sane(p)
	}
	if branch == "" && (v.LessThanOrEqual != "" || v.LessThan == "" && (from == "" || len(v.Changes) > 0)) {
		return nil, false
	}
	if v.LessThan == "" && branch == "" {
		if start.whole { // "22.2-EVO" is all of 22.2
			return []span{{from: from, to: after(from), toOpen: true, whole: true}}, true
		}
		return []span{{from: from, to: from}}, true
	}
	var ends []string
	if branch == "" {
		ends = strings.Split(strings.Trim(v.LessThan, " ,"), ",")
	} else if end, ok := n.read(branch); !ok || from == "" || end.branch != start.branch {
		return nil, false
	} else if len(v.Changes) == 0 {
		return []span{{from: from, to: after(branch), toOpen: true, whole: true}}, true
	}
	for _, c := range v.Changes { // "19.4R3-S4 before 19.4*" can be repaired in 19.4R3-S9
		if !strings.EqualFold(c.Status, "unaffected") || !strings.EqualFold(v.Status, "affected") {
			return nil, false
		}
		ends = append(ends, c.At)
	}
	if len(ends) > 1 && !strings.EqualFold(v.Status, "affected") {
		return nil, false // what's between them can be meant as well
	}
	var repairs []release
	for _, end := range ends {
		r, ok := n.read(strings.TrimLeft(end, " <"))
		if !ok || len(repairs) > 0 && r.branch != repairs[0].branch {
			return nil, false
		}
		if r.number == 1 && r.step == 0 {
			// Nothing in a branch is before its first release. So "before 22.1R1" ends where "22.1" begins.
			r.text = strings.TrimSuffix(r.text, "r1")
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
		if r.step == 0 { // all that came after it have the repair
			if len(list) > 0 {
				list[len(list)-1].since = r.text
			}
			break
		}
		from = n.write(r, r.number+1)
	}
	// "21.4 before 21.4R1" is fine: that's nothing at all.
	return list, len(list) > 0 || fine && compare(repairs[0].text, from) == 0
}

// junipers returns the machines that the statement is for, if it's only for some and all of them can be read.
func (s *Statement) junipers() []match.Criterion {
	var list []match.Criterion
	for _, platform := range s.Platforms {
		names, ok := cpe.Junipers(platform)
		if !ok || len(names) == 0 {
			return nil // it can be about any of them
		}
		for _, name := range names {
			c := match.Criterion{Criteria: cpe.Name{Part: "h", Vendor: junos.Vendor, Product: name, Version: cpe.NA}.String()}
			if !slices.Contains(list, c) {
				list = append(list, c)
			}
		}
	}
	return list
}
