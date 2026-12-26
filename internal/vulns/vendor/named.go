package vendor

import (
	"cmp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Named is a product that somebody says is affected, without versions that Read can make anything of.
type Named struct {
	Vendor  string `json:"vendor"` // both as in the NVD's names
	Product string `json:"product"`
	// Says is what they've written about the versions, for people to read. It's empty if that's nothing.
	Says string `json:"says,omitempty"`
}

// Commit is what a version is called that's only the name of a commit. Nobody can compare that, and nobody wants to read it.
const Commit = "commit"

// maxSays is how many versions Says has at most. Somebody who wants to know more reads the CVE.
const maxSays = 10

// Unread returns the products of the list that the statements name, and that nothing comes out of Read for.
// Some of these have the CVE, and nobody can tell yet which.
func Unread(statements []Statement) []Named {
	var out []Named
	read := map[cpe.Product]bool{}
	for _, c := range Read(statements) {
		for _, criterion := range c.Nodes[0].Criteria {
			if n, err := cpe.Parse(criterion.Criteria); err == nil {
				read[n.Key()] = true
			}
		}
	}
	says := map[cpe.Product][]string{}
	for _, s := range statements {
		p, ok := s.about()
		if !ok || read[p] || !s.affects() {
			continue
		}
		if says[p] == nil {
			says[p] = []string{}
			out = append(out, Named{Vendor: p.Vendor, Product: p.Name})
		}
		for _, v := range s.Versions {
			if text := v.text(); text != "" && !slices.Contains(says[p], text) {
				says[p] = append(says[p], text)
			}
		}
	}
	for i, n := range out {
		list := says[cpe.Product{Vendor: n.Vendor, Name: n.Product}]
		if len(list) > maxSays {
			list = append(list[:maxSays:maxSays], "and more")
		}
		out[i].Says = strings.Join(list, ", ")
	}
	// In the order in which the database gives them back.
	slices.SortFunc(out, func(a, b Named) int {
		return cmp.Or(cmp.Compare(a.Vendor, b.Vendor), cmp.Compare(a.Product, b.Product))
	})
	return out
}

// about returns the product that the statement is about, if it's one of the list.
func (s *Statement) about() (cpe.Product, bool) {
	if s.Product == "" && s.Vendor == "" {
		return Product("n/a", s.Package)
	}
	return Product(s.Vendor, s.Product)
}

// affects reports whether the statement can mean that some version is affected. Some only say which aren't.
func (s *Statement) affects() bool {
	return !strings.EqualFold(s.DefaultStatus, "unaffected") ||
		slices.ContainsFunc(s.Versions, func(v Version) bool { return !strings.EqualFold(v.Status, "unaffected") })
}

// text is what an entry says, in the words of whoever wrote it. "0" and the like only mean that there's no start.
func (v *Version) text() string {
	if v.Version == Commit {
		return ""
	}
	var parts []string
	if from := strings.TrimSpace(v.Version); !nothing(from) {
		parts = append(parts, from)
	}
	started, ranged := len(parts) > 0, false
	for _, end := range []struct{ word, version string }{{"before", v.LessThan}, {"up to", v.LessThanOrEqual}} {
		switch to := strings.TrimSpace(end.version); to {
		case "":
		case "*":
			if started {
				parts = append(parts, "and later")
			}
		default:
			parts, ranged = append(parts, end.word, to), true
		}
	}
	var changes []string
	affected := !strings.EqualFold(v.Status, "unaffected")
	for _, c := range v.Changes {
		at := strings.TrimSpace(c.At)
		switch {
		case at == "":
		case strings.EqualFold(c.Status, "unaffected"):
			changes = append(changes, "repaired in "+at)
		case strings.EqualFold(c.Status, "affected") && affected:
			changes = append(changes, "affected again from "+at)
		case strings.EqualFold(c.Status, "affected"):
			changes = append(changes, "affected from "+at)
		default:
			changes = append(changes, "not known from "+at)
		}
	}
	if len(parts) == 0 {
		return strings.Join(changes, ", ")
	}
	if ranged && len(parts) > 2 {
		parts = append([]string{"from"}, parts...)
	}
	text := strings.Join(parts, " ")
	if !affected {
		text = "not " + text
	}
	if len(changes) > 0 {
		text += " (" + strings.Join(changes, ", ") + ")"
	}
	return text
}
