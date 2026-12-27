package match

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Record is what's known about a CVE, as far as it decides which versions have it.
type Record struct {
	// CVE is its ID, which the makers' notices go by.
	CVE string
	// Description is the start of its text, as in Words.
	Description string
	Published   time.Time
	NVD, Vendor []Configuration
}

// Repair says which version of some software somebody should have.
type Repair struct {
	// Version is the lowest one, from the one that's there upwards, that no record names. It's empty if there's none.
	Version string
	// Later says that this version still has something, and that it has to be one after it. Many vendors only name
	// the last one that's affected.
	Later bool
	// Counted is the version at which the newest records of the same branch all begin, if that's newer than the one
	// that's there. Or it's the oldest branch that still gets repairs, if this one has stopped getting any. The maker has stopped
	// looking at this version, so it can have more than anybody says.
	Counted string
}

// enough is how many records in a row have to leave a version out before it counts as one that nobody looks at.
const enough = 10

// RepairOf finds the version that repairs everything which is likely for some software. It has one CPE name, as in a Match.
// Whatever else is known about it, such as the machine, counts as it does for the matches. records are all that there are about
// the product, not only those that it has: a version that repairs these can have others.
func RepairOf(software Service, records []Record) Repair { return Read(records).RepairOf(software) }

// Records are those about a product, read once for all of its versions. Several can use them at the same time.
type Records struct {
	list []Record
	// last is where the text of each says that it ends, as through finds it.
	last [][]string
	read reader
}

// Read reads the names and the texts in some records.
func Read(records []Record) *Records {
	rs := &Records{list: records, last: make([][]string, len(records)), read: reader{}}
	for i, r := range records {
		rs.last[i] = through.FindStringSubmatch(r.Description)
		for _, c := range slices.Concat(r.NVD, r.Vendor) {
			for _, n := range c.Nodes {
				for _, criterion := range n.Criteria {
					if _, ok := rs.read[criterion.Criteria]; !ok {
						name, err := cpe.Parse(criterion.Criteria)
						rs.read[criterion.Criteria] = readName{name, err}
					}
				}
			}
		}
	}
	return rs
}

// RepairOf is the function of the same name.
func (rs *Records) RepairOf(software Service) Repair {
	if len(software.CPEs) != 1 {
		return Repair{}
	}
	name := software.CPEs[0]
	have, err := cpe.Parse(name)
	if err != nil || !have.HasVersion() {
		return Repair{}
	}
	p := have.Key()
	type target struct {
		version string
		later   bool
		order   cpe.Version
	}
	now := have.Full()
	var targets []target
	type weighed struct {
		Record
		last cpe.Version // the end of what it names
		// Its text goes on to a later version than its range, and then nobody knows what comes after either.
		vague    bool
		from, to cpe.Version
	}
	var about []weighed
	itself := New(software)
	for i, r := range rs.list {
		if on := onlyOn[r.CVE]; on != nil {
			if here, _ := itself.isOn(on); !here {
				continue // no version ends it, because it's about another system
			}
		}
		var said []Notice
		said, r.NVD = settle(r.CVE, r.NVD)
		w := weighed{Record: r}
		found := false
		nvd, ends := r.NVD, endsOf(said, p)
		if ofQNAP(p) {
			var repaired []string
			nvd, repaired = undated(p.Canonical(), nvd)
			for _, version := range repaired {
				ends = append(ends, Criterion{EndExcluding: version})
			}
		}
		for _, c := range slices.Concat(rs.read.about(have, nvd), rs.read.about(have, r.Vendor), ends) {
			found = true
			t := target{version: revisionOf(p, c.EndExcluding)}
			if p == cpe.ESXi {
				if t.version, t.later = esxiEnd(have, c); t.version == "" {
					continue
				}
			}
			if t.version == "" {
				t.version, t.later = revisionOf(p, c.EndIncluding), true
			}
			if t.version == "" {
				n, err := cpe.Parse(c.Criteria)
				if _, some := n.VersionPrefix(); err != nil || !n.HasVersion() || some {
					continue
				}
				n = n.Normalize()
				t.version, t.later = whole(p, n.Version), true
				switch {
				case patch.MatchString(n.Update):
					t.version += n.Update // 9.9p1
				case specific(n.Update):
					t.version += "-" + n.Update
				}
			}
			t.order = cpe.ParseVersion(p, t.version)
			if p.Canonical() == dsm.product {
				t.order = cpe.ParseVersion(p, dsmPlaced(t.version))
			} else if c.EndIncluding != "" {
				if says := rs.last[i]; says != nil && p.Branch(says[1]) != "" && p.Branch(says[1]) == p.Branch(t.version) {
					if to := cpe.ParseVersion(p, says[1]); to.Compare(t.order) > 0 {
						w.vague, w.from, w.to = true, t.order, to
					}
				}
			}
			if t.order.Compare(w.last) > 0 {
				w.last = t.order
			}
			d := t.order.Compare(now)
			newer := d > 0
			if p.Canonical() == dsm.product {
				newer = dsmBehind(have.Version, t.version)
			}
			if newer || t.later && (d == 0 || sameRelease(have, t.version)) {
				targets = append(targets, t)
			}
		}
		if found {
			about = append(about, w)
		}
	}
	// The records that go furthest come first, because most versions fail on one of these.
	slices.SortStableFunc(about, func(a, b weighed) int { return b.last.Compare(a.last) })
	slices.SortStableFunc(targets, func(a, b target) int {
		if d := a.order.Compare(b.order); d != 0 || a.later == b.later {
			return d
		}
		if a.later {
			return 1
		}
		return -1
	})
	out := Repair{Counted: cmp.Or(rs.counted(have), rs.stillRepaired(have))}
	for i, t := range targets {
		if i > 0 && t.order.Compare(targets[i-1].order) == 0 && t.later == targets[i-1].later {
			continue
		}
		version := t.version
		if t.later {
			version = after(p, version)
		}
		if p.Canonical() == dsm.product {
			version = dsmPlaced(version)
		}
		if lineOf(p) >= 0 && !strings.Contains(version, "_") {
			version += "_000000" // the first one of a release, whatever the model
		}
		with := have
		with.Version, with.Update = version, cpe.Any
		one := software
		one.CPEs = []string{with.String()}
		s := New(one)
		s.read = rs.read
		at := slices.IndexFunc(about, func(r weighed) bool {
			return s.named(r.Record) || r.vague && with.Full().Compare(r.from) > 0 && with.Full().Compare(r.to) <= 0
		})
		if at < 0 {
			out.Version, out.Later = t.version, t.later
			break
		}
		// It probably names the next version, too. MySQL has 1,700 records, and hundreds of versions that they end with.
		about[0], about[at] = about[at], about[0]
	}
	return out
}

// through is how a text says which version is the last one that's affected: "1.x through 2.7.11".
var through = regexp.MustCompile(`(?i)\bthrough (?:version )?v?(\d+(?:\.\d+)+)`)

// after returns a version that comes after one, and before every other that a record could name.
func after(p cpe.Product, version string) string {
	switch p.Canonical() {
	case openSSH:
		if !strings.Contains(version, "p") {
			return version + "a" // 10.6p1 comes after 10.6, and before 10.6.1
		}
	case dsm.product:
		if next, ok := dsmAfter(version); ok {
			return next
		}
	case cpe.ESXi:
		if v, ok := cpe.ReadESXi(version); ok {
			return v.With(v.Update, v.Build+1).Text
		}
	case cpe.EXOS:
		if v, ok := cpe.ReadEXOS(version); ok && !v.Odd {
			if v.Line == 0 {
				return fmt.Sprintf("%d.%d.%d", v.Release[0], v.Release[1], v.Release[2]+1) // the patches of 22.6.1 count as 22.6.1
			}
			return fmt.Sprintf("%d.%d.%d-patch%d-%d", v.Release[0], v.Release[1], v.Release[2], v.Line, v.Patch+1)
		}
	}
	return version + ".0.1"
}

// endsOf returns the versions of a product at which something is repaired by its maker's notices, as ends of criteria.
func endsOf(said []Notice, p cpe.Product) (list []Criterion) {
	for _, n := range said {
		if want, err := cpe.Parse(n.criterion.Criteria); err != nil || want.Key() != p.Canonical() {
			continue
		}
		switch n.says {
		case "affected":
			list = append(list, Criterion{EndExcluding: n.criterion.EndExcluding})
		case "repaired":
			list = append(list, Criterion{EndExcluding: n.criterion.StartIncluding})
		}
	}
	return list
}

// endless are the doubts that no newer version ends, because the record doesn't say in this version's own terms
// where it ends.
var endless = []Caveat{Update, Edition, Unspecific, EveryVersion, Branches, Unrepaired, OtherNumbers, FIPS, OlderLine}

// named reports whether a record means this version. Whoever updates wants to be rid of what's only possible as well:
// what only matters on some systems, or in ssh and scp, or what the vendor and the NVD don't agree on. And if it takes
// OpenSSH 10.6p2, nobody should stop at 10.6.
func (s Software) named(r Record) bool {
	m, ok := s.Consider(r.CVE, r.NVD, r.Vendor)
	if !ok || slices.Contains(m.Caveats, Conditional) && slices.Contains(m.Caveats, Disputed) {
		return false // the NVD has ruled it out, and the vendor only says that something in some version has it
	}
	if slices.Contains(m.Caveats, OlderLine) && slices.ContainsFunc(s.names, func(n name) bool { return n.Key() == cpe.ESXi }) {
		return true // the newer line ends that
	}
	return !slices.ContainsFunc(m.Caveats, func(c Caveat) bool { return slices.Contains(endless, c) })
}

// counted returns the version at which the newest records about the branch of this one all begin, if this one is
// older. If they began at different ones, that would just be when each mistake was made. Microsoft only looks at SQL
// Server from the last service pack on, for example, and whoever doesn't have that would look healthier than the others.
func (rs *Records) counted(have cpe.Name) string {
	p := have.Key()
	branch := p.Branch(have.Version)
	if branch == "" {
		return ""
	}
	recent := slices.Clone(rs.list)
	slices.SortStableFunc(recent, func(a, b Record) int { return b.Published.Compare(a.Published) })
	all, now, n := "", have.Full(), 0
	for _, r := range recent {
		first, mine := "", false
		for _, c := range slices.Concat(rs.read.about(have, r.NVD), rs.read.about(have, r.Vendor)) {
			if p.Branch(c.EndIncluding+c.EndExcluding) != branch {
				continue
			}
			mine = true
			if c.StartIncluding == "" || cpe.ParseVersion(p, c.StartIncluding).Compare(now) <= 0 {
				return "" // the version is still looked at
			}
			if first == "" || cpe.ParseVersion(p, c.StartIncluding).Compare(cpe.ParseVersion(p, first)) < 0 {
				first = c.StartIncluding
			}
		}
		if !mine {
			continue
		}
		if all == "" {
			all = first
		}
		if first != all {
			return ""
		}
		if n++; n == enough {
			return all
		}
	}
	return ""
}
