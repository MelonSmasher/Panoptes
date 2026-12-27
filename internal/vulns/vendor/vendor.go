// Package vendor reads what the makers of software, and others who give out CVE IDs, say about
// the versions that a CVE affects. The NVD passes that on, long before it has looked into the CVE
// itself, and for most of the new ones that's all there is.
//
// Nobody checks these statements. Names are whatever somebody typed, and so are many versions. So
// this only takes what can't mean anything else, and leaves out the rest: a vulnerability that's
// missed is no worse than before, and one that's made up is. What it takes comes out in the form of
// the NVD's own criteria, for package match.
package vendor

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Statement is what somebody says about one product. The names of the fields are those of the CVE
// program's records.
type Statement struct {
	Vendor  string `json:"vendor,omitempty"`
	Product string `json:"product,omitempty"`
	// Package is what some give instead of a product.
	Package       string    `json:"packageName,omitempty"`
	DefaultStatus string    `json:"defaultStatus,omitempty"`
	Platforms     []string  `json:"platforms,omitempty"`
	Modules       []string  `json:"modules,omitempty"`
	Versions      []Version `json:"versions,omitempty"`
}

// Version is one version, or a range that starts with it.
type Version struct {
	Version         string   `json:"version,omitempty"`
	Status          string   `json:"status,omitempty"`
	Type            string   `json:"versionType,omitempty"`
	LessThan        string   `json:"lessThan,omitempty"`
	LessThanOrEqual string   `json:"lessThanOrEqual,omitempty"`
	Changes         []Change `json:"changes,omitempty"`
}

// Change is where the status changes within a range.
type Change struct {
	At     string `json:"at,omitempty"`
	Status string `json:"status,omitempty"`
}

const (
	// maxVersions is how many versions a statement can list. Longer ones are about builds.
	maxVersions = 200
	maxLength   = 60 // of a version
)

// Read returns the criteria that the statements come to. The first ones about a product count if
// several say the same.
func Read(statements []Statement) []match.Configuration {
	var out []match.Configuration
	about := []cpe.Product{} // each of out
	unclear := map[cpe.Product]bool{}
	for _, s := range statements {
		p, ok := s.about()
		if !ok {
			continue
		}
		if len(s.Versions) == 0 || len(s.Versions) > maxVersions {
			unclear[p] = unclear[p] || len(s.Versions) > 0 || strings.EqualFold(s.DefaultStatus, "affected")
			continue
		}
		criteria, clear, closed := s.criteria(p)
		unclear[p] = unclear[p] || !clear
		if len(criteria) == 0 {
			continue
		}
		c := match.Configuration{Nodes: []match.Node{{Operator: "OR", Criteria: criteria}}, Closed: closed}
		on := s.systems(p)
		if p == junos || p == evolved {
			on = s.junipers()
		}
		if len(on) > 0 {
			c.Operator = "AND"
			c.Nodes = append(c.Nodes, match.Node{Operator: "OR", Criteria: on})
		}
		out, about = append(out, c), append(about, p)
	}
	for i, p := range about {
		// One statement says that no others are affected. Another one may be about just those.
		out[i].Closed = out[i].Closed && !unclear[p]
	}
	return out
}

// span is a range of versions. A bound that's empty doesn't limit anything.
type span struct {
	from, to string
	toOpen   bool // to isn't in it
	fromOpen bool
	// unclear says that a branch in there was repaired earlier.
	unclear bool
	// whole says that it's a whole branch.
	whole bool
	// edition is the NVD's word for the line of versions that it's about, if there are several.
	edition string
	// guess says that the entry couldn't be read, and that this is where it can be.
	guess bool
	names string // the branches that it names, each with a space on both sides
	later bool   // it says that all later ones are, too
	// since is the release from which on all of the branch have the repair, if the end is that of an earlier one.
	since string
	// loose says that nobody but the vendor says so, and that this vendor's ranges aren't always right.
	loose bool
}

// criteria returns the versions that are affected, or nothing if it isn't clear which. clear says that
// these are all that the statement names, and closed that no others are affected.
func (s *Statement) criteria(p cpe.Product) (out []match.Criterion, clear, closed bool) {
	clear, closed = true, strings.EqualFold(s.DefaultStatus, "unaffected")
	var affected, alone, fine, guesses []span
	itself := true // each affected entry goes from a version up to the same one
	_, counted := numberings[p]
	// inDoubt are versions that nobody is sure about, whatever the others say: an exception that can't be read, or "unknown".
	var inDoubt []span
	doubt := func(v *Version, spans []span, ok bool) {
		if clear = false; !ok {
			if spans, ok = v.somewhere(p); !ok {
				spans = []span{{}} // it can be about any version
			}
		}
		inDoubt = append(inDoubt, spans...)
	}
	for _, v := range s.Versions {
		spans, ok := v.spans(p, s.structured())
		if ok && !s.structured() && v.Type == "" && len(spans) == 1 && spans[0].from == spans[0].to && strings.EqualFold(v.Status, "affected") {
			// Many who only list versions list those that repaired it. Whether these are, the others tell.
			alone, spans = append(alone, spans...), nil
		}
		switch {
		case strings.EqualFold(v.Status, "affected"):
			// If it can't be read, the others still say something.
			for _, a := range spans {
				if a.guess {
					guesses = append(guesses, a)
				} else {
					affected = append(affected, a)
				}
			}
			clear = clear && ok
			itself = itself && v.upToItself()
		case strings.EqualFold(v.Status, "unaffected"):
			switch {
			case ok:
				fine = append(fine, spans...)
			case counted:
				doubt(&v, nil, false)
			default:
				return nil, false, false // it might be an exception to one of the others
			}
		default:
			if closed = false; counted {
				doubt(&v, spans, ok)
			}
		}
	}
	// Next to ranges of what's affected, nobody lists what's repaired. Oracle writes "8.4.0-8.4.13, 9.7.0-9.7.4, 26.10".
	ranged := slices.ContainsFunc(affected, func(a span) bool { return a.from != a.to })
	alone = slices.DeleteFunc(alone, func(one span) bool {
		repaired := !ranged || slices.ContainsFunc(affected, func(a span) bool { return a.toOpen && a.to == one.to })
		clear = clear && !repaired
		return repaired
	})
	if itself && len(affected) > 0 {
		clear = false
	}
	if len(affected) == 0 && strings.EqualFold(s.DefaultStatus, "affected") && len(fine) == 1 && fine[0].from != "" && fine[0].to == "" && !fine[0].fromOpen {
		// Everything is, up to the version that repaired it.
		affected = []span{{to: fine[0].from, toOpen: true}}
		fine = nil
	}
	if p == sqlServer && strings.Contains(" "+clean(s.Product), " cu") {
		all := len(affected)
		affected = cumulative(p, affected)
		clear = clear && len(affected) == all
	}
	if counted {
		// "Affected before 23.2R2, and unaffected before 22.1R1" is how Juniper says where it began. So nothing here contradicts the rest, and
		// what couldn't be read takes nothing away from it.
		guesses = without(p, between(p, guesses, affected), fine)
		affected, alone, fine = without(p, affected, fine), without(p, alone, fine), nil
	}
	for _, a := range slices.Concat(affected, alone) {
		if a.to == "" && a.from == "" || slices.ContainsFunc(fine, func(f span) bool { return overlap(p, a, f) }) {
			return nil, false, false
		}
	}

	// One that stands alone is no end of a range, so it doesn't take any apart.
	ranges := append(lines(p, joined(affected)), lines(p, alone)...)
	if slices.Contains(loose, p) {
		ranges = backed(p, ranges, affected)
	}
	// This comes last, so that nothing gets surer because something else is in doubt.
	for _, x := range inDoubt {
		ranges = append(without(p, ranges, []span{x}), within(p, ranges, x)...)
	}
	for _, a := range append(ranges, guesses...) {
		c := match.Criterion{Vulnerable: true, Criteria: cpe.Name{Part: p.Part(), Vendor: p.Vendor, Product: p.Name, SoftwareEdition: a.edition}.String()}
		if a.fromOpen {
			c.StartExcluding = a.from
		} else {
			c.StartIncluding = a.from
		}
		if a.toOpen {
			c.EndExcluding = a.to
		} else {
			c.EndIncluding = a.to
		}
		switch {
		case a.to == "" && !a.guess:
			c.Caveat = match.Unrepaired
		case a.unclear:
			c.Caveat = match.Branches
		case a.loose:
			c.Caveat = match.Loose
		}
		// What's left behind a repair is no less unclear if only a part of the software has it. The NVD can settle
		// which branch was repaired, and nobody has to stay possible for good who has the repair.
		if c.Caveat != match.Branches && (s.oddModule() || s.oddPlatform(p) || slices.Contains(unsure, p)) {
			c.Caveat = match.Conditional
		}
		if c = asQNAP(p, c); !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, clear, clear && closed && len(out) > 0
}

// loose are products whose makers' ranges are never sure by themselves. Grafana's go across branches that the NVD leaves out: at 320
// versions where they'd be likely, the NVD said no 69 times. Of Forgejo's, there's none that the NVD has looked into as well.
var loose = []cpe.Product{{Vendor: "grafana", Name: "grafana"}, {Vendor: "forgejo", Name: "forgejo"}}

// structured reports whether somebody has filled in the statement with care. Only the newer form of
// the records asks for this, and what's older was often typed in as one text.
func (s *Statement) structured() bool { return strings.EqualFold(s.DefaultStatus, "unaffected") }

// joined makes one range of two if the second one goes on where the first one ends, with a repair of the same version. Grafana
// writes "up to 11.6.14", and "from 11.6.14 before 11.6.14+security-04". Otherwise a server with that repair would be in the first one.
func joined(list []span) []span {
	more := func(a, b span) bool { // b is that second one
		return !a.toOpen && a.to != "" && b.from == a.to && !b.fromOpen && b.toOpen && strings.HasPrefix(b.to, a.to+security)
	}
	var out []span
	for _, a := range list {
		if slices.ContainsFunc(list, func(first span) bool { return more(first, a) }) {
			continue
		}
		if i := slices.IndexFunc(list, func(second span) bool { return more(a, second) }); i >= 0 {
			a.to, a.toOpen = list[i].to, true
		}
		out = append(out, a)
	}
	return out
}

// backed says which parts of the ranges are only the vendor's word. Whoever names the version that repaired it has looked at that
// branch: all that Grafana says of such branches was right, and where the NVD didn't agree, that one was wrong. What's in older
// branches, or only goes up to the newest version of its day, stays possible. said is what the vendor has written.
func backed(p cpe.Product, list, said []span) []span {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	var out []span
	for _, a := range list {
		if a.to == "" || a.unclear {
			out = append(out, a) // that's a caveat of its own
			continue
		}
		b := p.Branch(a.to)
		repaired := b != "" && slices.ContainsFunc(said, func(o span) bool {
			return o.toOpen && !o.whole && o.to != "" && p.Branch(o.to) == b && at(o.to).Compare(at(a.to)) >= 0
		})
		switch {
		case !repaired || at(b).Compare(at(a.to)) >= 0:
			a.loose = true
			out = append(out, a)
		case a.from != "" && at(a.from).Compare(at(b)) >= 0:
			out = append(out, a)
		default:
			older, newer := a, a
			older.to, older.toOpen, older.loose = b, true, true
			newer.from, newer.fromOpen = b, false
			out = append(out, older, newer)
		}
	}
	return out
}

// lines takes ranges apart that others end in, or that cover several branches. Jenkins has two lines that
// have nothing to do with each other: one with a new version each week, such as 2.441, and one that's
// supported for longer, such as 2.426.2. BIND has versions for customers, such as 9.18.50-S1.
func lines(p cpe.Product, list []span) []span {
	var special func(version string) bool
	var edition string
	switch p {
	case jenkins:
		edition, special = "lts", func(version string) bool { return strings.Count(version, ".") > 1 }
	case bind:
		edition, special = "supported_preview", preview.MatchString
	case cpe.ESXi:
		return list // the build says which of its lines a range is about, and package match knows them
	default:
		return split(p, list, p.OneLine())
	}
	var ordinary, others []span
	for _, a := range list {
		if special(cmp.Or(a.to, a.from)) {
			a.edition = edition
			others = append(others, a)
		} else {
			a.edition = cpe.NA
			ordinary = append(ordinary, a)
		}
	}
	return append(split(p, ordinary, p == jenkins), split(p, others, false)...)
}

var (
	jenkins   = cpe.Product{Vendor: "jenkins", Name: "jenkins"}
	bind      = cpe.Product{Vendor: "isc", Name: "bind"}
	sqlServer = cpe.Product{Vendor: "microsoft", Name: "sql_server"}
	preview   = regexp.MustCompile(`-s\d`)
)

// firstCU are the first builds of SQL Server with a cumulative update, by the start of the year's versions.
// They're what Microsoft and the NVD begin with in nearly every CVE.
var firstCU = map[string]string{"14.0": "14.0.3006.16", "15.0": "15.0.4003.23", "16.0": "16.0.4003.1", "17.0": "17.0.4006.2"}

// cumulative cuts ranges to the builds of SQL Server with a cumulative update. Each year has two lines, with
// repairs of their own: one with those updates, and one that only gets repairs of vulnerabilities, "GDR". Its
// builds have the lower numbers. Sometimes Microsoft has the first line begin where the year does, and then
// 16.0.1230 would be affected up to 16.0.4335, although it has every repair there is.
func cumulative(p cpe.Product, list []span) []span {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	var out []span
	for _, a := range list {
		first := firstCU[p.Branch(cmp.Or(a.to, a.from))]
		if first == "" || a.to != "" && at(a.to).Compare(at(first)) <= 0 {
			continue
		}
		if a.from == "" || at(a.from).Compare(at(first)) < 0 {
			a.from, a.fromOpen = first, false
		}
		out = append(out, a)
	}
	return out
}

// split takes ranges apart that others end in. "Before 2.5.14" and "before 2.6.11" are about two
// branches: what's between them may be in the second one, or a repaired version of the first.
func split(p cpe.Product, list []span, oneLine bool) []span {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	var out []span
	for _, a := range list {
		first := "" // the earliest end of another range that's within this one
		for _, b := range list {
			if b.to == "" || a.from != "" && at(b.to).Compare(at(a.from)) <= 0 || a.to != "" && at(b.to).Compare(at(a.to)) >= 0 {
				continue
			}
			if first == "" || at(b.to).Compare(at(first)) < 0 {
				first = b.to
			}
		}
		if first == "" {
			out = append(out, a)
			continue
		}
		out = append(out, span{from: a.from, fromOpen: a.fromOpen, to: first, toOpen: true, unclear: a.unclear, edition: a.edition})
		if a.to != "" { // without an end, it only says where all of it began
			// The first version of the rest is the one that repaired the other. In one line, that's no repair of this.
			rest := span{from: first, fromOpen: !oneLine, to: a.to, toOpen: a.toOpen, unclear: true, edition: a.edition}
			if oneLine {
				out = append(out, rest)
			} else {
				out = append(out, outside(p, rest, list)...)
			}
		}
	}
	if oneLine {
		for i := range out {
			out[i].unclear = false
		}
		return out
	}
	// The end of a range is a repair in its own branch. Whoever gives no start, or only one range, or one that
	// others end in, may not know that older branches were repaired as well.
	// QNAP is exact with that: "5.1.x" up to a build of 5.2 is all of 5.1, which never got a repair of its own.
	_, exact := qnapLetters[p]
	var clear []span
	for _, a := range out {
		if a.to == "" || a.from == a.to || a.whole || a.from != "" && !a.unclear && (len(out) > 1 || exact) {
			clear = append(clear, a)
			continue
		}
		branch := p.Branch(a.to)
		switch {
		case branch != "" && a.from != "" && at(a.from).Compare(at(branch)) >= 0 && !a.unclear, !a.unclear && oneBranch(p, a):
			clear = append(clear, a) // all of it is in one branch
		case branch == "" || at(branch).Compare(at(a.to)) >= 0 || a.from != "" && at(a.from).Compare(at(branch)) >= 0:
			a.unclear = true // the repair started a new one, or came after an earlier one
			clear = append(clear, a)
		default:
			clear = append(clear, span{from: a.from, fromOpen: a.fromOpen, to: branch, toOpen: true, unclear: true, edition: a.edition}, span{from: branch, to: a.to, toOpen: a.toOpen, edition: a.edition})
		}
	}
	return clear
}

// outside takes out of the rest of a range what comes after the repair of another branch. "Before 7.13.1.70, before 8.3.1.30 and before
// 8.6.1.10" says that 7.13.1.80 and 8.3.1.40 have the repair. Of 616 such versions, the NVD says so for 586. In most of the others, it had
// left out that the branch was repaired by itself.
func outside(p cpe.Product, rest span, list []span) (out []span) {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	own := p.Branch(rest.to)
	var repairs []string
	for _, b := range list {
		if branch := p.Branch(b.to); b.toOpen && !b.whole && branch != "" && branch != own && at(b.to).Compare(at(rest.from)) >= 0 && at(b.to).Compare(at(rest.to)) < 0 {
			repairs = append(repairs, b.to)
		}
	}
	slices.SortFunc(repairs, func(a, b string) int { return at(a).Compare(at(b)) })
	for _, fix := range repairs {
		if at(fix).Compare(at(rest.from)) < 0 {
			continue // a second one in the same branch
		}
		if at(fix).Compare(at(rest.from)) > 0 {
			before := rest
			before.to, before.toOpen = fix, true
			out = append(out, before)
		}
		rest.from, rest.fromOpen = after(p.Branch(fix)), false
	}
	if at(rest.from).Compare(at(rest.to)) >= 0 {
		return out // the later one was repaired with the first version of its branch
	}
	// If all that's left is in the branch of the repair, that's no less clear than any other.
	rest.unclear = rest.fromOpen || own == "" || at(rest.from).Compare(at(own)) < 0
	return append(out, rest)
}

// without takes what's fine out of ranges.
func without(p cpe.Product, list, fine []span) []span {
	for _, f := range fine {
		var rest []span
		for _, a := range list {
			if !overlap(p, a, f) {
				rest = append(rest, a)
				continue
			}
			if f.from != "" {
				before := a
				before.to, before.toOpen = f.from, !f.fromOpen
				more, _ := before.sane(p)
				rest = append(rest, more...)
			}
			if f.to != "" {
				later := a
				if later.from, later.fromOpen = f.to, false; !f.toOpen {
					later.from, later.fromOpen = numberings[p].next(f.to)
				}
				more, _ := later.sane(p)
				rest = append(rest, more...)
			}
		}
		list = rest
	}
	return list
}

// within returns what ranges have in common with one that's in doubt.
func within(p cpe.Product, list []span, x span) (out []span) {
	compare := func(a, b string) int { return cpe.ParseVersion(p, a).Compare(cpe.ParseVersion(p, b)) }
	for _, a := range list {
		if !overlap(p, a, x) {
			continue
		}
		if x.from != "" && (a.from == "" || compare(x.from, a.from) > 0) {
			a.from, a.fromOpen = x.from, x.fromOpen
		}
		if x.to != "" && (a.to == "" || compare(x.to, a.to) < 0) {
			a.to, a.toOpen = x.to, x.toOpen
		}
		a.unclear, a.guess = true, true
		more, _ := a.sane(p)
		out = append(out, more...)
	}
	return out
}

func overlap(p cpe.Product, a, b span) bool {
	ends := func(a, b span) bool { // a ends before b starts
		if a.to == "" || b.from == "" {
			return false
		}
		c := cpe.ParseVersion(p, a.to).Compare(cpe.ParseVersion(p, b.from))
		return c < 0 || c == 0 && (a.toOpen || b.fromOpen)
	}
	return !ends(a, b) && !ends(b, a)
}

var (
	// number is a version that can be compared with others.
	number = regexp.MustCompile(`^\d{1,9}(\.\d{1,9}){0,5}([-_.]?(p|rc|beta|alpha|b|a|pre|m|cr|sp|s)[-_.]?\d{0,4}|[a-z]{1,2})?$`)
	// branch is every version that starts like that.
	branch = regexp.MustCompile(`^(\d{1,9}(?:\.\d{1,9}){0,3})\.[x*]$`)
	// ends are the first and the last version of a range, in one text.
	ends = regexp.MustCompile(`^([\d.]+)\s*-\s*([\d.]+)$`)
	// limit is one end of a range in words of its own.
	limit = regexp.MustCompile(`^(<=|>=|<|>|=)\s*(\S+)$`)

	grafana = cpe.Product{Vendor: "grafana", Name: "grafana"}
	// security is what Grafana puts behind the number of a version that it has repaired once more: "11.6.14+security-04".
	security = "+security-"
	secured  = regexp.MustCompile(`^[0-9.]{1,40}\+security-\d{1,3}$`)

	powerStore = cpe.Product{Vendor: "dell", Name: "powerstoreos"}
	// build is what Dell writes behind a version of PowerStore: "4.1.0.6-2771237". Each version has only one, and the NVD
	// leaves it out. With it, a device that only says 4.1.0.6 would be older than its own version.
	build = regexp.MustCompile(`-\d{7}$`)
)

// notVersions are kinds of versions that no software calls itself by. Packages aren't what it does either, but "rpm" often only
// means the way to sort them.
var notVersions = []string{"git", "date", "commit", "original_commit_for_fix"}

// plain returns a version that's nothing but one.
func plain(p cpe.Product, s string) (string, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > 1 && s[0] == 'v' {
		s = s[1:]
	}
	if v, ok := cpe.ReadEXOS(s); ok && p == cpe.EXOS {
		return s, len(s) <= maxLength && !v.Odd
	}
	if p == cpe.ESXi {
		v, ok := cpe.ReadESXi(s)
		return v.Text, ok && len(s) <= maxLength
	}
	if p == powerStore {
		s = build.ReplaceAllString(s, "")
	}
	if p == grafana {
		// Some of the records have a backslash in front of the plus sign.
		s = strings.ReplaceAll(s, `\+`, "+")
		if start, _, ok := strings.Cut(s, security); ok && secured.MatchString(s) {
			return s, number.MatchString(start)
		}
	}
	return s, len(s) <= maxLength && (number.MatchString(s) || p.HasBuild(s))
}

// nothing are ways to say that a range has no start.
func nothing(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "0", "0.0", "0.0.0", "*", "-", "unspecified", "n/a", "all", "any":
		return true
	}
	return false
}

// spans returns the versions that one entry is about. ok is false if that isn't clear, or if there may be more to it.
// structured is that of the statement.
func (v *Version) spans(p cpe.Product, structured bool) (list []span, ok bool) {
	v = v.ofQNAP(p)
	if slices.Contains(notVersions, strings.ToLower(v.Type)) {
		return nil, false
	}
	if n, ok := numberings[p]; ok {
		return v.releases(p, n)
	}
	if v.LessThan == "" && v.LessThanOrEqual == "" {
		return v.words(p)
	}
	if v.LessThan != "" && v.LessThanOrEqual != "" {
		return nil, false
	}
	from, ok := v.start(p)
	if !ok {
		return nil, false
	}
	s, ok := v.end(p, from)
	if !ok {
		if structured && len(v.Changes) == 0 {
			// Nobody has said anything about the branches in between that aren't in the list. So there's more to it.
			list, _ = (&Version{Status: v.Status, Changes: v.fixes(p)}).repairs(p, span{from: from})
		}
		return list, false
	}
	if len(v.Changes) > 0 {
		return v.repairs(p, s)
	}
	if p == eos && !s.toOpen && s.to != "" && strings.Trim(s.to, "0123456789.") == "" {
		s.to, s.toOpen = after(s.to), true // 4.26.0F is meant by "up to and including 4.26.0" too
	}
	return s.sane(p)
}

// upToItself reports whether the entry is a range from a version up to the same one, included. That one is affected. But if
// a statement has nothing else, the NVD mostly says that all before it are too, as for Node.js. So nobody has said that
// they aren't. Whoever has real ranges next to it, such as Grafana, means only this one.
func (v *Version) upToItself() bool {
	return v.LessThanOrEqual != "" && strings.EqualFold(strings.TrimSpace(v.Version), strings.TrimSpace(v.LessThanOrEqual))
}

// repairs reads a range that changes on the way. If every change is a repair, each is for a branch of
// its own: "repaired in 1.26.2 and in 1.27.1" means up to 1.26.2, and from 1.27 up to 1.27.1.
func (v *Version) repairs(p cpe.Product, s span) ([]span, bool) {
	at := func(s string) cpe.Version { return cpe.ParseVersion(p, s) }
	var fixes []string
	for _, c := range v.Changes {
		fix, ok := plain(p, c.At)
		if !ok || !strings.EqualFold(v.Status, "affected") || !strings.EqualFold(c.Status, "unaffected") ||
			s.to != "" && at(fix).Compare(at(s.to)) > 0 {
			return nil, false
		}
		fixes = append(fixes, fix)
	}
	slices.SortFunc(fixes, func(a, b string) int { return at(a).Compare(at(b)) })
	var list []span
	for i, fix := range fixes {
		one := span{from: s.from, to: fix, toOpen: true}
		if i > 0 {
			one.from = p.Branch(fix)
			if one.from == "" || at(one.from).Compare(at(fixes[i-1])) <= 0 {
				return nil, false // two repairs in one branch
			}
			if at(one.from).Compare(at(fix)) >= 0 {
				continue // it came with the first version of the branch
			}
		}
		more, ok := one.sane(p)
		if !ok {
			return nil, false
		}
		list = append(list, more...)
	}
	return list, true
}

// words reads an entry that has all of it in one text: a version, a branch such as 2.4.x, limits such
// as ">= 1.2, < 1.3.5", the first and the last version, such as Oracle's "8.4.0-8.4.13", or words such as "1.2 and earlier".
func (v *Version) words(p cpe.Product) ([]span, bool) {
	if len(v.Changes) > 0 || len(v.Version) > maxLength {
		return nil, false
	}
	if one, ok := plain(p, v.Version); ok && !nothing(one) {
		return []span{{from: one, to: one}}, true
	}
	if m := branch.FindStringSubmatch(strings.ToLower(strings.TrimSpace(v.Version))); m != nil {
		return []span{{from: m[1], to: after(m[1]), toOpen: true, whole: true}}, true
	}
	if m := ends.FindStringSubmatch(strings.TrimSpace(v.Version)); m != nil {
		from, ok := plain(p, m[1])
		to, ok2 := plain(p, m[2])
		// In one branch it can't mean anything else. 1.2.3-4 is a version, and 8.0.0-9.6.0 leaves out what was
		// repaired on the way.
		if b := p.Branch(from); !ok || !ok2 || b == "" || b != p.Branch(to) {
			return nil, false
		}
		return span{from: from, to: to}.sane(p)
	}
	if s, ok := v.said(p); ok {
		return s.sane(p)
	}
	var s span
	for _, part := range strings.Split(v.Version, ",") {
		m := limit.FindStringSubmatch(strings.TrimSpace(part))
		if m == nil {
			return nil, false
		}
		n, ok := plain(p, m[2])
		if !ok {
			return nil, false
		}
		switch {
		case m[1] == "=" && s == span{}:
			s = span{from: n, to: n}
		case m[1][0] == '<' && s.to == "":
			s.to, s.toOpen = n, m[1] == "<"
		case m[1][0] == '>' && s.from == "":
			s.from, s.fromOpen = n, m[1] == ">"
		default:
			return nil, false
		}
	}
	if s.to == "" {
		return nil, false // the end is most likely in an entry of its own
	}
	return s.sane(p)
}

// after returns the first version that isn't in a branch any more.
func after(branch string) string {
	parts := strings.Split(branch, ".")
	last := []byte(parts[len(parts)-1])
	i := len(last) - 1
	for ; i >= 0 && last[i] == '9'; i-- {
		last[i] = '0'
	}
	if i < 0 || last[i] < '0' || last[i] > '9' {
		last = slices.Insert(last, i+1, '1') // 23.4x99 is followed by 23.4x100
	} else {
		last[i]++
	}
	parts[len(parts)-1] = string(last)
	return strings.Join(parts, ".")
}

// sane returns the range, if it has something in it.
func (s span) sane(p cpe.Product) ([]span, bool) {
	if s.from != "" && s.to != "" {
		if c := cpe.ParseVersion(p, s.from).Compare(cpe.ParseVersion(p, s.to)); c > 0 || c == 0 && (s.toOpen || s.fromOpen) {
			return nil, false
		}
	}
	return []span{s}, true
}

// systems are the names of operating systems that the matcher can check.
var systems = map[string][]string{
	"windows": {"microsoft:windows"},
	"linux":   {"linux:linux_kernel"},
	"macos":   {"apple:macos"},
	"freebsd": {"freebsd:freebsd"},
	"netbsd":  {"netbsd:netbsd"},
	"openbsd": {"openbsd:openbsd"},
	"unix":    {"linux:linux_kernel", "freebsd:freebsd", "netbsd:netbsd", "openbsd:openbsd", "apple:macos"},
}

var (
	// anywhere are platforms that don't narrow anything down.
	anywhere = []string{"", "all", "any", "n/a"}
	// machines are kinds of processors. Nobody can tell from outside.
	machines = []string{"x86", "x64", "x86_64", "64 bit", "32 bit", "arm", "arm64", "aarch64", "32-bit systems", "x64-based systems", "arm64-based systems"}
	// embedded are systems that devices run, and that nobody asks a computer for.
	embedded = []string{"android", "rtos"}
)

// systems returns the operating systems that the statement is for, if it's only for some.
func (s *Statement) systems(of cpe.Product) []match.Criterion {
	var list []match.Criterion
	for _, p := range s.Platforms {
		if s.itself(of, p) {
			continue
		}
		p = strings.ToLower(strings.TrimSpace(p))
		if slices.Contains(machines, p) {
			continue
		}
		on := systems[p]
		if len(on) == 0 {
			return nil
		}
		for _, name := range on {
			c := match.Criterion{Criteria: "cpe:2.3:o:" + name + ":-:*:*:*:*:*:*:*"}
			if !slices.Contains(list, c) {
				list = append(list, c)
			}
		}
	}
	return list
}

// itself reports whether a platform is only the product again. Extreme's statements about Switch Engine say that
// it's for the platform Switch Engine, and that narrows nothing down. Makers of telephones, firewalls and printers write "Linux" or
// "Windows", but a device comes with its system: it can't be on a computer with that one.
func (s *Statement) itself(of cpe.Product, platform string) bool {
	if of.Part() == "o" {
		system := strings.ToLower(strings.TrimSpace(platform))
		if len(systems[system]) > 0 || slices.Contains(embedded, system) {
			return true
		}
	}
	p, ok := Product(s.Vendor, platform)
	return ok && p == of
}

// oddPlatform reports whether the statement is for something that can't be checked.
func (s *Statement) oddPlatform(of cpe.Product) bool {
	return slices.ContainsFunc(s.Platforms, func(p string) bool {
		if s.itself(of, p) {
			return false
		}
		p = strings.ToLower(strings.TrimSpace(p))
		return len(systems[p]) == 0 && !slices.Contains(anywhere, p) && !slices.Contains(machines, p)
	})
}

// oddModule reports whether the statement is for a part that the software needn't have.
func (s *Statement) oddModule() bool {
	return slices.ContainsFunc(s.Modules, func(m string) bool { return !strings.HasSuffix(strings.ToLower(strings.TrimSpace(m)), "core_module") })
}

// clean is how names are compared: in lower case, without punctuation.
func clean(s string) string { return cleanBut(s, 0) }

// cleanBut is clean, but one more character stays.
func cleanBut(s string, more rune) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != more }), " ")
}

var digits = regexp.MustCompile(`\d+`)

// maxName is how long a product's name can be to have a number in it that changes.
const maxName = 200

// Product returns the name that the NVD has for a product, if it's one of those that somebody has
// looked at. See names.txt.
func Product(vendor, product string) (cpe.Product, bool) {
	from := name{clean(vendor), clean(product)}
	if p, ok := names[from]; ok {
		return p, true
	}
	if len(from.product) > maxName {
		return cpe.Product{}, false
	}
	// clean leaves no "#" in what somebody has typed, so only the list can have one.
	for _, at := range digits.FindAllStringIndex(from.product, -1) {
		if p, ok := names[name{from.vendor, from.product[:at[0]] + anyNumber + from.product[at[1]:]}]; ok {
			return p, true
		}
	}
	return cpe.Product{}, false
}

// Products lists the products that there can be statements about.
func Products() []cpe.Product {
	var list []cpe.Product
	for _, p := range names {
		if !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b cpe.Product) int {
		return cmp.Or(cmp.Compare(a.Vendor, b.Vendor), cmp.Compare(a.Name, b.Name))
	})
	return list
}
