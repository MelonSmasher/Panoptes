package match

import (
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// sideBySide is software whose maker repairs several lines at the same time, under one name and with one row of numbers.
// AXIS OS 10.12.213 has repairs that 11.6 doesn't, so "before 11.7.57" says nothing about any 10.12.
type sideBySide struct {
	product cpe.Product
	// lines are the starts of the versions that are repaired by themselves.
	lines []string
	// own reports instead whether a version from a record is of the same line as the device's, if every release is one.
	own func(device, version string) bool
	// named are the NVD's own names for some of the lines.
	named map[string]string
	// clean takes out what the NVD has as affected, although it's the version that repaired it.
	clean func(cpe.Product, []Configuration) (rest []Configuration, repaired []string)
	// unclear says that nobody can tell from the version alone whether it's really of its line.
	unclear bool
}

var severalLines = []sideBySide{
	axisOS, idrac9, dsm,
	{product: qts, own: sameQNAP, clean: undated},
	{product: qutsHero, own: sameQNAP, clean: undated},
}

// lineOfVersion returns the line that a version is of, or nothing.
func (l sideBySide) lineOfVersion(version string) string {
	i := slices.IndexFunc(l.lines, func(line string) bool { return version == line || strings.HasPrefix(version, line+".") })
	if i < 0 {
		return ""
	}
	return l.lines[i]
}

// ownLine leaves out what a record says about other lines than the one that a version is of. If it says nothing about that one,
// what it says about a newer line is only possible. Versions of no such line, and all other software, stay as they are.
//
// A record can have a configuration for each model, and what it says about this line on one of them is nothing about the others. So
// it only counts if this device is that model for sure, or for what's said about exactly the same models.
func (s Software) ownLine(configurations []Configuration) []Configuration {
	var several *sideBySide
	mine, version := "", ""
	for _, n := range s.names {
		for i := range severalLines {
			if l := &severalLines[i]; n.Key().Canonical() == l.product {
				if several, mine, version = l, l.lineOfVersion(n.Version), n.Version; l.own != nil {
					mine = "its own"
				}
			}
		}
	}
	if several == nil {
		return configurations
	}
	if several.clean != nil {
		configurations, _ = several.clean(several.product, configurations)
	}
	configurations = several.begin(configurations)
	if mine == "" {
		return configurations
	}
	line := func(c Criterion) (string, bool) { // and whether it's about this software
		want, err := cpe.Parse(c.Criteria)
		if err != nil || !c.Vulnerable || want.Key().Canonical() != several.product {
			return "", false
		}
		if named := several.named[want.Product]; named != "" {
			return named, true
		}
		end := c.EndExcluding + c.EndIncluding
		if end == "" && want.HasVersion() {
			end = want.Version
		}
		if several.own != nil {
			// From 7.1 to before 7.1.1-42962-8, 7.1 has it as well, and was never repaired by itself.
			if several.own(version, end) || c.StartIncluding != "" && several.own(version, c.StartIncluding) {
				return mine, true
			}
			return "", true
		}
		return several.lineOfVersion(end), true
	}
	type about struct {
		own  bool   // it says something about this line
		on   string // the machines that it's about
		here truth  // whether this device is one of them
	}
	all := make([]about, len(configurations))
	for i, c := range configurations {
		all[i].own = slices.ContainsFunc(c.Nodes, func(n Node) bool {
			return slices.ContainsFunc(n.Criteria, func(c Criterion) bool { l, _ := line(c); return l == mine })
		})
		all[i].on, all[i].here = s.machinesOf(c)
	}
	out := make([]Configuration, len(configurations))
	for i, c := range configurations {
		decided := slices.ContainsFunc(all, func(o about) bool { return o.own && (o.here == true_ || o.on == all[i].on) })
		out[i] = c
		out[i].Nodes = make([]Node, len(c.Nodes))
		for k, n := range c.Nodes {
			out[i].Nodes[k] = n
			out[i].Nodes[k].Criteria = nil
			for _, criterion := range n.Criteria {
				if l, about := line(criterion); about && l != mine {
					if decided && !several.unclear {
						continue
					}
					if criterion.Caveat == "" {
						criterion.Caveat = Branches
					}
				}
				out[i].Nodes[k].Criteria = append(out[i].Nodes[k].Criteria, criterion)
			}
		}
	}
	return out
}

// begin gives the names that stand for one line their start, which the NVD leaves out. "axis_os_2024 before 11.11.126" says nothing
// about 10.12, and nothing about 11.9.
func (l sideBySide) begin(configurations []Configuration) []Configuration {
	out := slices.Clone(configurations)
	for i := range out {
		out[i].Nodes = slices.Clone(out[i].Nodes)
		for k := range out[i].Nodes {
			list := slices.Clone(out[i].Nodes[k].Criteria)
			for j, c := range list {
				want, err := cpe.Parse(c.Criteria)
				if err == nil && want.Key().Canonical() == l.product && c.StartIncluding+c.StartExcluding == "" && c.EndIncluding+c.EndExcluding != "" {
					list[j].StartIncluding = l.named[want.Product]
				}
			}
			out[i].Nodes[k].Criteria = list
		}
	}
	return out
}

// machinesOf returns the machines that a configuration is about, as a text for comparing, and whether this device is one of them.
// If it names none, it's about all of them.
func (s Software) machinesOf(c Configuration) (which string, here truth) {
	here = true_
	if !strings.EqualFold(c.Operator, "AND") || c.Negate {
		return "", here
	}
	var names []string
	for _, n := range c.Nodes {
		var list []cpe.Name
		for _, criterion := range n.Criteria {
			if want, err := cpe.Parse(criterion.Criteria); err == nil && !criterion.Vulnerable && want.Part == "h" {
				list, names = append(list, want), append(names, criterion.Criteria)
			}
		}
		switch {
		case len(list) == 0:
		case n.Negate || len(list) < len(n.Criteria):
			here = min(here, unknown)
		default:
			here = min(here, s.isOneOf(list))
		}
	}
	slices.Sort(names)
	return strings.Join(names, " "), here
}

// isOneOf reports whether this device is one of some machines. If it can be several models, all of them have to be.
func (s Software) isOneOf(list []cpe.Name) truth {
	switch {
	case s.any:
		return true_
	case len(s.models) == 0:
		return unknown
	}
	least, most := true_, false_
	for _, model := range s.models {
		best := false_
		for _, want := range list {
			best = max(best, hardware(model, want).truth)
		}
		least, most = min(least, best), max(most, best)
	}
	if least == most {
		return least
	}
	return unknown
}

// namesMachine reports whether a configuration says which machines it's about.
func namesMachine(c Configuration) bool {
	return slices.ContainsFunc(c.Nodes, func(n Node) bool {
		return slices.ContainsFunc(n.Criteria, func(c Criterion) bool { return !c.Vulnerable && strings.HasPrefix(c.Criteria, "cpe:2.3:h:") })
	})
}
