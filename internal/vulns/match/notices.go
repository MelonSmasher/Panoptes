package match

import (
	_ "embed"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

//go:embed notices.txt
var noticeList string

// Notice is what a maker says in a notice of its own about some versions.
type Notice struct {
	// By is who says it, for people, and Link where.
	By, Link string
	// says is affected, repaired, fips, open or some. See notices.txt.
	says      string
	criterion Criterion
	// swapped says that the NVD has the repaired versions as the affected ones. The notice only counts until it has put that right.
	swapped bool
}

// Affected says whether the notice says that the versions between its limits have it. Otherwise those aren't what the maker calls
// vulnerable, and nobody may be shown them as that.
func (n Notice) Affected() bool { return n.says == "affected" }

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// readable reports whether the limit of a notice is a version that can be compared, and nothing in it is a guess.
func readable(p cpe.Product, version string) bool {
	if p == cpe.EXOS {
		v, ok := cpe.ReadEXOS(version)
		return ok && !v.Odd
	}
	return strings.ContainsAny(version, "0123456789") && !strings.ContainsAny(version, " ,<>=*") && !cpe.ParseVersion(p, version).IsZero()
}

// notices are those that somebody has read, by CVE.
var notices = func() map[string][]Notice {
	m, err := parseNotices(noticeList)
	if err != nil {
		panic(err) // the tests read the same list
	}
	return m
}()

func parseNotices(list string) (map[string][]Notice, error) {
	m := map[string][]Notice{}
	for i, line := range strings.Split(list, "\n") {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		for k := range f {
			f[k] = strings.TrimSpace(f[k])
		}
		swapped := len(f) == 8 && f[7] == "swapped" && slices.Contains([]string{"affected", "repaired", "some"}, f[2])
		if len(f) != 7 && !swapped || slices.Contains(f, "") || !slices.Contains([]string{"affected", "repaired", "fips", "open", "some"}, f[2]) || !strings.HasPrefix(f[6], "https://") {
			return nil, fmt.Errorf("match: line %d of the notices isn't one", i+1)
		}
		cves := strings.Fields(f[0])
		for _, one := range strings.Fields(f[1]) {
			vendor, name, _ := strings.Cut(one, ":")
			p := cpe.Product{Vendor: vendor, Name: name}
			from, before := cpe.ParseVersion(p, f[3]), cpe.ParseVersion(p, f[4])
			if name == "" || p.Canonical() != p || !readable(p, f[3]) || !readable(p, f[4]) || from.Compare(before) >= 0 {
				return nil, fmt.Errorf("match: line %d of the notices has no product, or no versions", i+1)
			}
			n := Notice{By: f[5], says: f[2], swapped: swapped, criterion: Criterion{
				Vulnerable: true, Criteria: cpe.Name{Part: p.Part(), Vendor: vendor, Product: name}.String(), StartIncluding: f[3], EndExcluding: f[4],
			}}
			for _, cve := range cves {
				if !cveID.MatchString(cve) {
					return nil, fmt.Errorf("match: line %d of the notices has %q instead of a CVE", i+1, cve)
				}
				n.Link = strings.ReplaceAll(f[6], "{cve}", strings.ToLower(cve))
				for _, o := range m[cve] {
					if o.criterion.Criteria == n.criterion.Criteria && from.Compare(cpe.ParseVersion(p, o.criterion.EndExcluding)) < 0 && cpe.ParseVersion(p, o.criterion.StartIncluding).Compare(before) < 0 {
						return nil, fmt.Errorf("match: line %d of the notices is about versions that another line is about", i+1)
					}
				}
				m[cve] = append(m[cve], n)
			}
		}
	}
	return m, nil
}

// Noticed returns the products that the notices about a CVE are for. Some CVEs name none anywhere else, so without this, nobody would
// think of comparing them.
func Noticed(cve string) (list []cpe.Product) {
	for _, n := range notices[cve] {
		if want, err := cpe.Parse(n.criterion.Criteria); err == nil && !slices.Contains(list, want.Key()) {
			list = append(list, want.Key())
		}
	}
	return list
}

// WithNotices returns every CVE that somebody has read a notice about.
func WithNotices() []string { return slices.Sorted(maps.Keys(notices)) }

// Swapped returns the CVEs of which the NVD had the repaired versions as the affected ones when somebody read the notice.
func Swapped() (cves []string) {
	for cve, list := range notices {
		if slices.ContainsFunc(list, func(n Notice) bool { return n.swapped }) {
			cves = append(cves, cve)
		}
	}
	slices.Sort(cves)
	return cves
}

// PutRight reports whether the NVD has put right what it had swapped: it says the same as the notice about the first version of each line.
func PutRight(cve string, nvd []Configuration) bool {
	return !slices.ContainsFunc(notices[cve], func(n Notice) bool {
		if !n.swapped {
			return false
		}
		first, err := cpe.Parse(n.criterion.Criteria)
		if err != nil {
			return true
		}
		first.Version = n.criterion.StartIncluding
		_, affected := New(Service{CPEs: []string{first.String()}}).Evaluate(nvd)
		return affected != (n.says != "repaired")
	})
}

// settle returns the notices that count for a CVE, and what counts of the NVD's. As long as that has it swapped, nothing of it does: it
// also has the versions before the first affected one.
func settle(cve string, nvd []Configuration) ([]Notice, []Configuration) {
	list := notices[cve]
	if !slices.ContainsFunc(list, func(n Notice) bool { return n.swapped }) {
		return list, nvd
	}
	if PutRight(cve, nvd) {
		return slices.DeleteFunc(slices.Clone(list), func(n Notice) bool { return n.swapped }), nvd
	}
	return list, nil
}

// Consider decides whether a CVE applies to the service. If its maker has said so in a notice that somebody has read, that
// counts. Otherwise it's what Weigh says.
func (s Software) Consider(cve string, nvd, vendor []Configuration) (Match, bool) {
	list, nvd := settle(cve, nvd)
	for _, have := range s.names {
		n, caveats, ok := noticeOf(list, have.Name)
		switch {
		case !ok:
			continue
		case n.says == "repaired" && len(caveats) == 0:
			return Match{}, false
		case n.says == "repaired":
			// Some versions like this one are repaired, so nobody else can be sure of it either.
			m, ok := s.Weigh(nvd, vendor)
			if ok && m.Confidence == Likely {
				m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), caveats...)
			}
			return m, ok
		case n.says == "some":
			// It's about some of the devices with this version. Which others it can't be about, the NVD may know. If neither it nor
			// the record says anything about this software, the notice is all there is.
			if len(About(have.String(), nvd))+len(About(have.String(), vendor)) == 0 {
				caveats = append(caveats, Conditional)
				break
			}
			m, ok := s.Weigh(nvd, vendor)
			if ok && m.Confidence == Likely {
				m.Source, m.Confidence, m.Caveats = Vendor, Possible, append(slices.Clone(m.Caveats), Conditional)
			}
			return m, ok
		case n.says == "fips":
			caveats = append(caveats, FIPS)
		case n.says == "open":
			caveats = append(caveats, Branches)
		}
		m := Match{Source: Vendor, CPE: have.String(), Criterion: n.criterion, Confidence: Likely, Caveats: caveats}
		if len(caveats) > 0 {
			m.Confidence = Possible
		}
		return m, true
	}
	return s.Weigh(nvd, vendor)
}

// noticeOf returns what the notices say about this version. If there are caveats, it isn't clear whether this one is meant.
func noticeOf(list []Notice, have cpe.Name) (Notice, []Caveat, bool) {
	for _, n := range list {
		want, err := cpe.Parse(n.criterion.Criteria)
		if err != nil || !have.HasVersion() || have.Part != want.Part || have.Key().Canonical() != want.Key() {
			continue
		}
		if fits, caveats := compare(have, want, n.criterion); fits {
			return n, caveats, true
		}
	}
	return Notice{}, nil, false
}

// NoticeFor returns the notice that a match goes by, for showing where that's from. name is the CPE name that was compared, and nvd what
// the NVD says about the CVE.
func NoticeFor(cve, name string, nvd []Configuration) (Notice, bool) {
	have, err := cpe.Parse(name)
	if err != nil {
		return Notice{}, false
	}
	list, _ := settle(cve, nvd)
	n, _, ok := noticeOf(list, have)
	return n, ok && n.says != "repaired"
}
