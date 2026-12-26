package match

import (
	_ "embed"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// ESXi goes by its build. VMware says for each line which build repairs something. The NVD only lists the releases that are affected by
// their names, and leaves some out.

//go:embed esxi.txt
var esxiList string

// esxiRelease is a release as the NVD calls it.
type esxiRelease struct {
	// update is 3 in "Update 3d", and name is d. Before 7.0, name is the month of the patch, such as 202102, and since 9.0 it's the
	// number, such as 9.0.2.0100, or 9.0.0 for the first one. Otherwise, it's empty for the first release, and for the first one of an update.
	update int
	name   string
	builds []int
}

func (r esxiRelease) first() int { return slices.Min(r.builds) }
func (r esxiRelease) last() int  { return slices.Max(r.builds) }

var (
	// esxiUpdate is the NVD's "update_3d", "b" for a release before the first update, or "-" for the very first one.
	esxiUpdate = regexp.MustCompile(`^(?:-|update_(\d)([a-z]?)|([a-z]))$`)
	// esxiPatch is 670-202102001: a month, and which part of that month's patch it is.
	esxiPatch = regexp.MustCompile(`^\d{3}-(\d{6})\d{3}`)
	// esxiPackage is the number of a release's package, such as 1.20.16321839, with the build at the end.
	esxiPackage = regexp.MustCompile(`^\d{1,2}\.\d{1,3}\.(\d{7,9})$`)
)

// esxiReleases are those of each version, such as 8.0, the oldest first.
var esxiReleases = func() map[string][]esxiRelease {
	m := map[string][]esxiRelease{}
	for line := range strings.Lines(esxiList) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if len(f) < 3 {
			panic("match: esxi.txt: " + line) // the tests read the same list
		}
		r := esxiRelease{name: short(f[1])}
		if u := esxiUpdate.FindStringSubmatch(f[1]); u != nil {
			r.update, _ = strconv.Atoi(u[1])
			r.name = u[2] + u[3]
		}
		for _, s := range f[2:] {
			build, err := strconv.Atoi(s)
			if err != nil {
				panic("match: esxi.txt: " + line)
			}
			r.builds = append(r.builds, build)
		}
		if before := m[f[0]]; len(before) > 0 && before[len(before)-1].first() >= r.first() {
			panic("match: esxi.txt: " + line)
		}
		m[f[0]] = append(m[f[0]], r)
	}
	return m
}()

// short leaves out the last number of a release since 9.0 if it's 0: 9.0.2.0 is 9.0.2, and the NVD calls the first one 9.0.0.
func short(number string) string {
	if strings.Count(number, ".") < 3 {
		return number
	}
	return strings.TrimSuffix(number, ".0")
}

// esxiOf returns the release that a host has, or the last one of its line before that. exact says that it's this very one.
func esxiOf(mine cpe.ESXiVersion) (is esxiRelease, exact bool) {
	for _, r := range esxiReleases[mine.Release] {
		switch {
		case r.update != mine.Line():
		case slices.Contains(r.builds, mine.Build):
			return r, true
		case r.first() < mine.Build:
			is = r
		}
	}
	return is, false
}

// monthly reports whether it's one of those before 7.0, which got a patch in some months.
func monthly(v cpe.ESXiVersion) bool { return !v.Numbered() && v.Release < "7" }

// esxiNamed returns the release that the NVD means with a version and its update. known says that the list has it. The update is -1 if
// that's no name of a release.
func esxiNamed(want cpe.ESXiVersion, update string) (r esxiRelease, known bool) {
	list := esxiReleases[want.Release]
	r.name = short(want.Text)
	if m := esxiPackage.FindStringSubmatch(update); m != nil {
		build, _ := strconv.Atoi(m[1])
		if i := slices.IndexFunc(list, func(o esxiRelease) bool { return slices.Contains(o.builds, build) }); i >= 0 {
			return list[i], true
		}
	}
	if !want.Numbered() {
		if m := esxiPatch.FindStringSubmatch(update); m != nil {
			r.name = m[1]
		} else if m := esxiUpdate.FindStringSubmatch(update); m != nil {
			r.update, _ = strconv.Atoi(m[1])
			r.name = m[2] + m[3]
		} else {
			return esxiRelease{update: -1}, false
		}
	}
	if i := slices.IndexFunc(list, func(o esxiRelease) bool { return o.update == r.update && o.name == r.name }); i >= 0 {
		return list[i], true
	}
	return r, false
}

// esxiFits compares a host with a criterion, as compare does. node has the criteria next to it, which can be about other lines.
func esxiFits(have, want cpe.Name, c Criterion, node []Criterion) (fits bool, caveats []Caveat) {
	possible := func(why Caveat) (bool, []Caveat) { return true, []Caveat{why} }
	mine, ok := cpe.ReadESXi(have.Version)
	if !ok || mine.Build == 0 {
		return false, nil // without its build, nobody knows what's repaired
	}
	switch {
	case c.ranged():
		return esxiWithin(mine, c, node)
	case want.Version == cpe.Any:
		return possible(EveryVersion)
	case want.Version == cpe.NA:
		return possible(Unspecific)
	}
	theirs, ok := cpe.ReadESXi(want.Version)
	if !ok || theirs.Release != mine.Release {
		return false, nil
	}
	if want.Update == cpe.Any && strings.Count(theirs.Text, ".") == 1 {
		if monthly(mine) {
			return possible(Update) // the NVD has this for some that were repaired later in 6.7
		}
		return true, nil
	}
	is, exact := esxiOf(mine)
	listed, known := esxiNamed(theirs, want.Update)
	switch {
	case mine.Numbered() && known:
		return mine.Build <= listed.last(), nil
	case mine.Numbered() && theirs.Update == mine.Update:
		return possible(Update)
	case mine.Numbered():
		return theirs.Update > mine.Update, nil
	case listed.update < mine.Line():
		return false, nil // it's no release, or one of an older line, which says nothing about this one
	case monthly(mine) && is.builds == nil:
		return possible(Update) // nobody has listed the builds of 6.0
	case monthly(mine) && is.name != "" && !esxiPatch.MatchString(want.Update):
		return false, nil // it's the first release, or an update whose month isn't known
	case monthly(mine) && is.name != "" && listed.name == is.name:
		return possible(Update) // the NVD often lists the patch that repairs it as well, and that's of the last month
	case !exact && (!known || listed.name == is.name):
		return possible(Update) // it's one that the list doesn't have
	case listed.update > mine.Line():
		// Whatever came before one that's affected is, too, even if the NVD has left it out.
		return !known || listed.last() >= mine.Build, nil
	}
	return listed.name >= is.name, nil
}

// esxiWithin does the same with a range. A build that's older than the one with the repair is affected, whichever line it's of.
func esxiWithin(mine cpe.ESXiVersion, c Criterion, node []Criterion) (fits bool, caveats []Caveat) {
	order := func(v cpe.ESXiVersion) cpe.Version { return cpe.ParseVersion(cpe.ESXi, v.Text) }
	if start := c.StartIncluding + c.StartExcluding; start != "" {
		from, ok := esxiBound(start)
		if !ok { // nobody knows whether it begins before this one
			c.StartIncluding, c.StartExcluding = "", ""
			if fits, caveats = esxiWithin(mine, c, node); fits {
				caveats = append(caveats, OtherNumbers)
			}
			return fits, caveats
		}
		if n := order(mine).Compare(order(from)); n < 0 || n == 0 && c.StartExcluding != "" || from.Build == 0 && from.Release == mine.Release && from.Update > mine.Update {
			return false, nil
		}
	}
	end := c.EndIncluding + c.EndExcluding
	if end == "" {
		return true, nil
	}
	to, ok := esxiBound(end)
	if !ok {
		return true, []Caveat{OtherNumbers}
	}
	if to.Release != mine.Release {
		switch {
		case order(mine).Compare(order(to)) >= 0, slices.ContainsFunc(node, func(o Criterion) bool { return o != c && esxiAbout(o, mine) }):
			return false, nil // it's newer, or another one is about its own release
		case to.Build > 0:
			return true, []Caveat{OlderLine} // whether this release was repaired as well, the build of another one doesn't tell
		}
		return true, nil
	}
	numbers := strings.Count(to.Text, ".") + 1
	switch {
	case to.Build == 0 && numbers == 2:
		return c.EndIncluding != "", nil // "up to 7.0" is all of 7.0
	case to.Build == 0 && mine.Update != to.Update:
		return mine.Update < to.Update, nil
	case to.Build == 0 && numbers == 3 && c.EndExcluding != "":
		return false, nil
	case to.Build == 0:
		return true, []Caveat{Update}
	case to.Line() == mine.Line():
		return mine.Build < to.Build || mine.Build == to.Build && c.EndIncluding != "", nil
	case slices.ContainsFunc(node, func(o Criterion) bool { end := esxiRepair(o, mine); return end != nil && end.Line() == mine.Line() }):
		return false, nil // that one is about this line
	case mine.Build < to.Build:
		return true, nil
	case mine.Line() < to.Line():
		return true, []Caveat{OlderLine}
	}
	return false, nil
}

// esxiBound reads an end of a range. Since 9.0, a release's number says which build it has. 9 alone is where "9.x" begins, or where "8.x" ends.
func esxiBound(s string) (cpe.ESXiVersion, bool) {
	if oneNumber.MatchString(s) {
		return cpe.ESXiVersion{Release: s, Text: s}, true
	}
	v, ok := cpe.ReadESXi(s)
	if r, known := esxiNamed(v, ""); ok && known && v.Build == 0 {
		v.Build = r.first()
		v.Text += "-" + strconv.Itoa(v.Build)
	}
	return v, ok
}

var oneNumber = regexp.MustCompile(`^\d{1,2}$`)

// esxiRepair returns the build that repairs the release of a host, if a criterion names one.
func esxiRepair(c Criterion, mine cpe.ESXiVersion) *cpe.ESXiVersion {
	if to, ok := cpe.ReadESXi(c.EndIncluding + c.EndExcluding); ok && to.Build > 0 && to.Release == mine.Release {
		return &to
	}
	return nil
}

// esxiAbout reports whether a criterion is about the release that a host has, by one of its ends.
func esxiAbout(c Criterion, mine cpe.ESXiVersion) bool {
	from, _ := cpe.ReadESXi(c.StartIncluding + c.StartExcluding)
	to, _ := cpe.ReadESXi(c.EndIncluding + c.EndExcluding)
	return from.Release == mine.Release || to.Release == mine.Release
}

// weighESXi weighs what the NVD and others say about a host with ESXi. settled says that somebody has named the build that repairs its release,
// in its line or a newer one. Then that decides, and nothing that anybody says about other releases: CISA has "0 < esxi80u2sb-23305545" for a
// CVE that's long repaired in 7.0. The NVD's list says nothing more either, because it's made from VMware's statement by hand.
func (s Software) weighESXi(nvd, vendor []Configuration) (m Match, affected, settled bool) {
	if len(s.names) != 1 || s.names[0].Key() != cpe.ESXi {
		return Match{}, false, false
	}
	mine, ok := cpe.ReadESXi(s.names[0].Version)
	if !ok || mine.Build == 0 {
		return Match{}, false, false
	}
	var own []Configuration
	for _, c := range vendor {
		if len(c.Nodes) == 0 {
			continue
		}
		n := c.Nodes[0] // behind it is what it runs on
		n.Criteria = slices.DeleteFunc(slices.Clone(n.Criteria), func(c Criterion) bool { return !esxiAbout(c, mine) })
		if len(n.Criteria) > 0 {
			c.Nodes = append([]Node{n}, c.Nodes[1:]...)
			own = append(own, c)
		}
		settled = settled || slices.ContainsFunc(n.Criteria, func(c Criterion) bool {
			end := esxiRepair(c, mine)
			return end != nil && end.Line() >= mine.Line()
		})
	}
	if !settled {
		return Match{}, false, false
	}
	a, byNVD := s.Evaluate(nvd)
	b, byVendor := s.Evaluate(own)
	switch {
	case !byVendor:
		return Match{}, false, true
	case byNVD && a.Confidence == Likely:
		a.Source = Both
		return a, true, true
	case byNVD:
		b.Source = Both
		return b, true, true
	}
	b.Source = Vendor
	// That it's older than the repair of a newer update is weak if the NVD has looked into it, and leaves this release out.
	if end := esxiRepair(b.Criterion, mine); b.Confidence == Likely && end != nil && end.Line() != mine.Line() && len(About(b.CPE, nvd)) > 0 {
		b.dispute()
	}
	return b, true, true
}

// esxiEnd returns the version of ESXi at which a criterion ends, for whoever wants to be rid of it. later says that it's the last one
// that's affected. It's empty if there's no build for it, or if it's of an older line than the host's: nobody goes back to that.
func esxiEnd(have cpe.Name, c Criterion) (version string, later bool) {
	mine, _ := cpe.ReadESXi(have.Version)
	var v cpe.ESXiVersion
	if c.ranged() {
		end, ok := cpe.ReadESXi(c.EndIncluding + c.EndExcluding)
		if !ok {
			return "", false
		}
		v, later = end, c.EndIncluding != ""
		first := "-" // of 7.0
		if end.Update > 0 {
			first = "update_" + strconv.Itoa(end.Update)
		}
		r, known := esxiNamed(end, first) // since 9.0, it's the one with this number
		switch {
		case v.Build > 0:
		case later || !known:
			return "", false
		default:
			v = v.With(max(r.update, end.Update), r.first())
		}
	} else {
		want, err := cpe.Parse(c.Criteria)
		theirs, ok := cpe.ReadESXi(want.Version)
		if err != nil || !ok {
			return "", false
		}
		r, known := esxiNamed(theirs, want.Update)
		if !known {
			return "", false
		}
		v, later = theirs.With(max(r.update, theirs.Update), r.last()), true
	}
	if v.Release == mine.Release && v.Line() < mine.Line() {
		return "", false
	}
	return v.Text, later
}

// esxiOn is for VMware's hypervisor.
func esxiOn(m Machine) (Itself, bool) {
	v, ok := cpe.ReadESXi(m.Version)
	if m.System != "esxi" || !ok || v.Build == 0 {
		return Itself{}, false
	}
	n := cpe.Name{Part: "o", Vendor: cpe.ESXi.Vendor, Product: cpe.ESXi.Name, Version: v.Text}
	return Itself{Product: "VMware ESXi", Version: v.Text, CPE: n.Normalize().String()}, true
}
