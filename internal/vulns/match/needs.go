package match

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Needs returns what has to be there for a criterion to matter, by the configurations that it comes from: the names of
// systems and machines that the software has to run on, or of other software next to it. One of them is enough. There
// are none if that can't be said in one list, as with several configurations that each need something else.
func Needs(criterion Criterion, configurations []Configuration) (names []string, software bool) {
	var from []Configuration
	for _, c := range configurations {
		if slices.ContainsFunc(c.Nodes, func(n Node) bool { return slices.Contains(n.Criteria, criterion) }) {
			from = append(from, c)
		}
	}
	itself, err := cpe.Parse(criterion.Criteria)
	if err != nil || len(from) != 1 || from[0].Negate {
		return nil, false
	}
	if c := from[0]; len(c.Nodes) == 1 || !strings.EqualFold(c.Operator, "AND") {
		if specific(itself.TargetSoftware) {
			return []string{titled(itself.TargetSoftware)}, false
		}
		return nil, false
	}
	if len(from[0].Nodes) != 2 || specific(itself.TargetSoftware) {
		return nil, false
	}
	other := from[0].Nodes[0]
	if slices.Contains(other.Criteria, criterion) {
		other = from[0].Nodes[1]
	}
	if other.Negate || len(other.Criteria) > 1 && strings.EqualFold(other.Operator, "AND") {
		return nil, false
	}
	for i, c := range other.Criteria {
		n, err := cpe.Parse(c.Criteria)
		if err != nil || i > 0 && software != (n.Part == "a") {
			return nil, false
		}
		name := systemName(n.Key())
		if software = n.Part == "a"; software {
			name = titled(n.Product)
		}
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return names, software
}

// systemName returns what people call a system.
func systemName(p cpe.Product) string {
	for name, s := range systems {
		if s.product == p {
			return name
		}
	}
	switch {
	case p == kernel:
		return "Linux"
	case p.Vendor == junos.Vendor && p != junos && p != evolved:
		name, series := strings.CutSuffix(p.Name, "_series")
		if name = strings.ToUpper(name); series {
			name += " Series"
		}
		return name
	case p.Vendor == "apple" && strings.HasPrefix(p.Name, "mac"):
		return "macOS"
	}
	return titled(p.Name)
}

// titled makes a name out of one that the NVD has: Windows Server 2003 from windows_server_2003.
func titled(name string) string {
	words := strings.Fields(strings.ReplaceAll(name, "_", " "))
	for i, w := range words {
		first, size := utf8.DecodeRuneInString(w)
		words[i] = string(unicode.ToUpper(first)) + w[size:]
	}
	return strings.Join(words, " ")
}
