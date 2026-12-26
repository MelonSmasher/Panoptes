package match

import (
	"regexp"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// QNAP repairs several branches at the same time, and the NVD lists the builds of each one by one.
var (
	qts      = cpe.Product{Vendor: "qnap", Name: "qts"}
	qutsHero = cpe.Product{Vendor: "qnap", Name: "quts_hero"}
)

func ofQNAP(p cpe.Product) bool { return p.Canonical() == qts || p.Canonical() == qutsHero }

// sameQNAP reports whether a version from a record is of the device's branch. Both systems have the same ones. QNAP also writes "5.x", and
// means all of them that begin with 5.
func sameQNAP(device, version string) bool {
	branch := qts.Branch(device)
	if major := strings.TrimLeft(version, "hc"); major != "" && strings.Trim(major, "0123456789") == "" {
		return strings.HasPrefix(branch, major+".")
	}
	return branch != "" && branch == qts.Branch(version)
}

// undated takes out the builds that a record has "without a day", after all others of their branch that have theirs, or where a range
// ends. Those are the ones that repaired it: 5.1.3.2578 with a dash comes after all the builds before, and QNAP says that it's repaired in
// "5.1.3.2578 build 20231110 and later". In all records until the end of 2026, that goes for 99 of 108. The other nine are in one record
// from 2019, which has no days at all.
func undated(p cpe.Product, configurations []Configuration) (rest []Configuration, repaired []string) {
	build := func(c Criterion) (cpe.Name, bool) {
		n, err := cpe.Parse(c.Criteria)
		if err != nil || !c.Vulnerable || n.Key().Canonical() != p {
			return n, false
		}
		_, number, ok := p.QNAPBuild(n.Version)
		return n, ok && number != ""
	}
	newest, ends := map[string]cpe.Version{}, map[string]bool{} // the newest build with its day, by branch
	for _, c := range configurations {
		for _, n := range c.Nodes {
			for _, criterion := range n.Criteria {
				if one, ok := build(criterion); ok && strings.HasPrefix(one.Update, "build") {
					if branch, v := p.Branch(one.Version), cpe.ParseVersion(p, one.Version); v.Compare(newest[branch]) > 0 {
						newest[branch] = v
					}
				}
				ends[criterion.EndExcluding] = true
			}
		}
	}
	rest = make([]Configuration, len(configurations))
	for i, c := range configurations {
		rest[i] = c
		rest[i].Nodes = make([]Node, len(c.Nodes))
		for k, n := range c.Nodes {
			rest[i].Nodes[k] = n
			rest[i].Nodes[k].Criteria = nil
			for _, criterion := range n.Criteria {
				one, ok := build(criterion)
				last := newest[p.Branch(one.Version)]
				if ok && one.Update == cpe.NA && (ends[one.Version] || !last.IsZero() && cpe.ParseVersion(p, one.Version).Compare(last) > 0) {
					repaired = append(repaired, one.Version)
				} else {
					rest[i].Nodes[k].Criteria = append(rest[i].Nodes[k].Criteria, criterion)
				}
			}
		}
	}
	return rest, repaired
}

// onlyRelease reports whether a version from a record is the release of a device's build, and says no build itself. Records until 2020
// have some of those: 4.3.3.
func onlyRelease(have cpe.Name, version string) bool {
	release, build, ok := have.Key().QNAPBuild(version)
	mine, number, ok2 := have.Key().QNAPBuild(have.Version)
	return ok && ok2 && build == "" && number != "" && release == mine
}

// qnapSays is the start of what a device says: the release, and mostly the build.
var qnapSays = regexp.MustCompile(`^(h?)(\d{1,2}\.\d{1,2}\.\d{1,2}(?:\.\d{4})?)(?:$|[^\d.])`)

// qnapOn is for QNAP's storage. Its two systems run on the same models and have numbers of their own, so it has to be known which one it is.
func qnapOn(m Machine) (Itself, bool) {
	says := qnapSays.FindStringSubmatch(m.Version)
	if says == nil {
		return Itself{}, false
	}
	name, product, version := "QTS", qts, says[2]
	switch {
	case m.System == "quts-hero":
		name, product, version = "QuTS hero", qutsHero, "h"+version
	case m.System != "qts" || says[1] != "":
		return Itself{}, false
	}
	return Itself{Product: name, Version: version, CPE: cpe.Name{Part: product.Part(), Vendor: product.Vendor, Product: product.Name, Version: version}.String()}, true
}
