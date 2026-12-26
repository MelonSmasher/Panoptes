package match

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// futureSmart are the lines of HP's firmware for its larger printers, the oldest first. The NVD has each as a product.
var futureSmart = []cpe.Product{{Vendor: "hp", Name: "futuresmart_3"}, {Vendor: "hp", Name: "futuresmart_4"}, {Vendor: "hp", Name: "futuresmart_5"}}

// futureSmartVersion is a version such as 2508402_000116. It starts with the line: 23 for FutureSmart 3, 24 for 4 and 25 for 5.
var futureSmartVersion = regexp.MustCompile(`^2([345])\d{5}_\d{6}$`)

//go:embed futuresmart.txt
var releaseList string

// futureSmartRelease is one of HP's releases of FutureSmart, such as 5.3. first and last are its revisions, such as 2503213: nearly always the same.
type futureSmartRelease struct {
	number      cpe.Version
	first, last string
}

// futureSmartReleases has those of each line, the oldest first.
var futureSmartReleases = func() map[cpe.Product][]futureSmartRelease {
	m := map[cpe.Product][]futureSmartRelease{}
	for line := range strings.Lines(releaseList) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		number, revisions, _ := strings.Cut(line, " = ")
		list := strings.Fields(revisions)
		p := cpe.Product{Vendor: "hp", Name: "futuresmart_" + number[:1]}
		r := futureSmartRelease{cpe.ParseVersion(p, number), list[0], list[len(list)-1]}
		if before := m[p]; r.first > r.last || len(before) > 0 && (before[len(before)-1].number.Compare(r.number) >= 0 || before[len(before)-1].last >= r.first) {
			panic("match: futuresmart.txt: " + line) // the tests read the same list
		}
		m[p] = append(m[p], r)
	}
	return m
}()

// sinceRelease returns -1 if a printer's revision came before one of HP's releases, 1 if it came after it, and 0 if it's that one. For a
// release that isn't in the list, that's sure up to the last known one before it, and from the first known one after it.
func sinceRelease(p cpe.Product, revision, number string) (order int, sure bool) {
	revision = revision[:len("2503213")]
	want := cpe.ParseVersion(p, number)
	for _, r := range futureSmartReleases[p] {
		switch n := r.number.Compare(want); {
		case n < 0 && revision <= r.last, n == 0 && revision < r.first:
			return -1, true
		case n == 0 && revision <= r.last:
			return 0, true
		case n >= 0 && revision >= r.first:
			return 1, true
		case n > 0:
			return 0, false
		}
	}
	return 0, false
}

// revisionOf returns the first revision of one of HP's releases, because that's what a printer says: 2503213 for 5.3. If nobody here
// knows the release, it's that of the next one. Whatever isn't a release stays as it is.
func revisionOf(p cpe.Product, version string) string {
	if lineOf(p) < 0 || !strings.Contains(version, ".") {
		return version
	}
	want := cpe.ParseVersion(p, version)
	for _, r := range futureSmartReleases[p] {
		if r.number.Compare(want) >= 0 {
			return r.first
		}
	}
	return version
}

// futureSmartWithin reports whether a printer's revision is between two limits that HP or the NVD gives as releases or as revisions. If it's
// not sure, the revision came between two releases, and only one of them is on the right side.
func futureSmartWithin(have cpe.Name, c Criterion) (fits, sure bool) {
	sure = true
	for _, limit := range []struct {
		version string
		fits    func(order int) bool
	}{
		{c.StartIncluding, func(n int) bool { return n >= 0 }}, {c.StartExcluding, func(n int) bool { return n > 0 }},
		{c.EndIncluding, func(n int) bool { return n <= 0 }}, {c.EndExcluding, func(n int) bool { return n < 0 }},
	} {
		if limit.version == "" {
			continue
		}
		order, known := have.Full().Compare(cpe.ParseVersion(have.Key(), limit.version)), true
		if strings.Contains(limit.version, ".") {
			order, known = sinceRelease(have.Key(), have.Version, limit.version)
		}
		if known && !limit.fits(order) {
			return false, true
		}
		sure = sure && known
	}
	return true, sure
}

//go:embed hp.txt
var hpList string

// hpNumbers has the product numbers of each of HP's series.
var hpNumbers = func() map[string][]string {
	m := map[string][]string{}
	for line := range strings.Lines(hpList) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		series, numbers, ok := strings.Cut(line, " = ")
		if !ok || m[series] != nil {
			panic("match: hp.txt: " + line) // the tests read the same list
		}
		m[series] = strings.Fields(numbers)
	}
	return m
}()

// futureSmartOf returns what one of HP's printers runs. HP's product numbers are what the NVD goes by, and a printer says its
// series: an M528 is one of seven.
func futureSmartOf(m Machine) (Itself, bool) {
	v := futureSmartVersion.FindStringSubmatch(m.Firmware)
	if m.Maker != "HP" || v == nil {
		return Itself{}, false
	}
	it := Itself{
		ByFirmware: true, Product: "HP FutureSmart " + v[1], Version: m.Firmware,
		CPE: cpe.Name{Part: "o", Vendor: "hp", Product: "futuresmart_" + v[1], Version: m.Firmware}.String(),
	}
	if !m.ModelIsSure {
		return it, true
	}
	var series []string
	for _, word := range strings.Fields(strings.ToLower(m.Model)) {
		if hpNumbers[word] != nil {
			series = append(series, word)
		}
	}
	if len(series) == 1 {
		for _, number := range hpNumbers[series[0]] {
			it.Models = append(it.Models, fmt.Sprintf("cpe:2.3:h:hp:%s:-:*:*:*:*:*:*:*", number))
		}
	}
	return it, true
}

// lineOf returns which of the lines a product is, or -1.
func lineOf(p cpe.Product) int { return slices.Index(futureSmart, p) }

// laterLines returns the lines of a product that came after it.
func laterLines(p cpe.Product) []cpe.Product {
	if n := lineOf(p); n >= 0 {
		return futureSmart[n+1:]
	}
	return nil
}

// olderLine is for a printer with an older line of firmware than the one that a CVE was repaired in. If HP only names the
// newer one for this model, nobody says whether the older one has it. If it names the older one as well, that decides.
func (s Software) olderLine(configurations []Configuration) (Match, bool) {
	if len(s.names) != 1 || len(s.models) != 1 || lineOf(s.names[0].Key()) < 0 {
		return Match{}, false
	}
	mine := lineOf(s.names[0].Key())
	var found *Criterion
	for _, c := range configurations {
		here := false
		for _, n := range c.Nodes {
			for _, criterion := range n.Criteria {
				if want, err := cpe.Parse(criterion.Criteria); err == nil && !criterion.Vulnerable && s.check(criterion, n.Criteria).truth == true_ && want.Part == "h" {
					here = true
				}
			}
		}
		if !here || !strings.EqualFold(c.Operator, "AND") || c.Negate {
			continue
		}
		for _, n := range c.Nodes {
			for _, criterion := range n.Criteria {
				want, err := cpe.Parse(criterion.Criteria)
				if err != nil || !criterion.Vulnerable {
					continue
				}
				switch line := lineOf(want.Key()); {
				case line == mine:
					return Match{}, false
				case line > mine && found == nil:
					found = &criterion
				}
			}
		}
	}
	if found == nil {
		return Match{}, false
	}
	return Match{CPE: s.names[0].String(), Criterion: *found, Confidence: Possible, Caveats: []Caveat{OlderLine}, Platform: Confirmed}, true
}
