// Command vulnnames proposes lines for internal/vulns/vendor/names.txt, and checks those that are there.
//
//	go run ./internal/vulns/vendor/vulnnames [-only <part of a product's name>] nvdcve-2.0-2026.json.gz ...
//
// The files are the NVD's, one for each year: https://nvd.nist.gov/vuln/data-feeds. Nothing is fetched.
//
// A name isn't found by how it looks. It's proposed if the vendor and the NVD, in the same CVEs, end a range at the
// same version: the vendor for that name, and the NVD for its product. A person still has to read each line,
// because a product can have editions with versions of their own, and the evidence doesn't show that.
//
// It also says which lines of internal/vulns/match/notices.txt have served, because the NVD had something the wrong way round and has put
// that right.
//
// It ends with 1 if a name in the list stands for another product by the same evidence.
package main

import (
	"cmp"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

const (
	least = 3   // CVEs in which both name the same end
	share = 0.9 // of the CVEs with this name that both describe
	rival = 0.1 // how many another product can have, next to the first
)

func main() {
	only := flag.String("only", "", "only products of the NVD with this in their name")
	flag.Parse()
	contradicted, err := run(flag.Args(), *only, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vulnnames:", err)
		os.Exit(2)
	}
	if contradicted {
		os.Exit(1)
	}
}

func run(files []string, only string, out io.Writer) (contradicted bool, err error) {
	if len(files) == 0 {
		return false, errors.New("name at least one of the NVD's files")
	}
	e := evidence{}
	for _, name := range files {
		cves, err := read(name)
		if err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		for _, c := range cves {
			e.add(&c)
			if slices.Contains(match.Swapped(), c.ID) && match.PutRight(c.ID, c.Configurations) {
				if _, err := fmt.Fprintf(out, "The NVD has put %s right, so its lines in internal/vulns/match/notices.txt can go.\n", c.ID); err != nil {
					return false, err
				}
			}
		}
	}
	return e.write(out, only), nil
}

func read(name string) ([]feed.CVE, error) {
	f, err := os.Open(name) //nolint:gosec // whoever starts it says which
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	page, err := feed.ReadPage(z)
	if err != nil {
		return nil, err
	}
	return page.CVEs, nil
}

// name is what a vendor calls a product, the way that the list compares names.
type name struct{ vendor, product string }

// about is what's known about a name.
type about struct {
	cves   int                      // that both describe, with an end from the vendor
	agree  map[cpe.Product][]string // the CVEs in which the NVD ends this product at the same version
	listed cpe.Product              // what the list says
	known  bool
}

type evidence map[name]*about

// add notes what a CVE says about the names in it.
func (e evidence) add(c *feed.CVE) {
	theirs := map[cpe.Product]map[string]bool{}
	for _, configuration := range c.Configurations {
		for _, node := range configuration.Nodes {
			for _, criterion := range node.Criteria {
				n, err := cpe.Parse(criterion.Criteria)
				if err != nil || !criterion.Vulnerable || n.Key().Pattern() {
					continue
				}
				if end := endOf(criterion, n); end != "" {
					p := n.Key().Canonical()
					if theirs[p] == nil {
						theirs[p] = map[string]bool{}
					}
					theirs[p][end] = true
				}
			}
		}
	}
	if len(theirs) == 0 {
		return
	}
	ends := map[name][]string{}
	for _, s := range c.Statements {
		n := name{vendor.Key(s.Vendor), vendor.Key(s.Product)}
		if vendor.Nobody(s.Vendor) || vendor.Nobody(s.Product) {
			continue
		}
		for _, v := range s.Versions {
			for _, end := range []string{v.LessThan, v.LessThanOrEqual} {
				if end = version(end); end != "" && end != "*" {
					ends[n] = append(ends[n], end)
				}
			}
			for _, change := range v.Changes {
				ends[n] = append(ends[n], version(change.At))
			}
		}
	}
	for n, list := range ends {
		a := e[n]
		if a == nil {
			a = &about{agree: map[cpe.Product][]string{}}
			a.listed, a.known = vendor.Product(n.vendor, n.product)
			e[n] = a
		}
		a.cves++
		for p, there := range theirs {
			if slices.ContainsFunc(list, func(end string) bool { return there[end] }) {
				a.agree[p] = append(a.agree[p], c.ID)
			}
		}
	}
}

func endOf(c match.Criterion, n cpe.Name) string {
	if end := c.EndExcluding + c.EndIncluding; end != "" {
		return version(end)
	}
	if n.HasVersion() {
		return version(n.Version)
	}
	return ""
}

func version(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > 1 && s[0] == 'v' {
		s = s[1:]
	}
	return s
}

// proof returns the product that a name stands for, and the CVEs that say so.
func (a *about) proof() (p cpe.Product, cves []string, ok bool) {
	order := slices.SortedFunc(maps.Keys(a.agree), func(x, y cpe.Product) int {
		return cmp.Or(cmp.Compare(len(a.agree[y]), len(a.agree[x])), cmp.Compare(x.Vendor, y.Vendor), cmp.Compare(x.Name, y.Name))
	})
	if len(order) == 0 {
		return p, nil, false
	}
	first := len(a.agree[order[0]])
	if first < least || float64(first) < share*float64(a.cves) || len(order) > 1 && float64(len(a.agree[order[1]])) > rival*float64(first) {
		return p, nil, false
	}
	return order[0], a.agree[order[0]], true
}

// write writes the lines that the list doesn't have yet, and what's wrong with those that it has.
func (e evidence) write(out io.Writer, only string) (contradicted bool) {
	lines := map[cpe.Product][]string{}
	var wrong []string
	for n, a := range e {
		p, cves, ok := a.proof()
		if !ok || !strings.Contains(p.Vendor+":"+p.Name, only) {
			continue
		}
		slices.Sort(cves)
		proof := fmt.Sprintf("%s ; %s   (%d of %d CVEs, such as %s)", n.vendor, n.product, len(cves), a.cves, cves[len(cves)-1])
		switch {
		case !a.known:
			lines[p] = append(lines[p], proof)
		case a.listed.Canonical() != p:
			wrong = append(wrong, fmt.Sprintf("The list says %s:%s, and the evidence says %s:%s: %s\n", a.listed.Vendor, a.listed.Name, p.Vendor, p.Name, proof))
		}
	}
	slices.Sort(wrong)
	_, _ = io.WriteString(out, strings.Join(wrong, ""))
	for _, p := range slices.SortedFunc(maps.Keys(lines), func(x, y cpe.Product) int {
		return cmp.Or(cmp.Compare(x.Vendor, y.Vendor), cmp.Compare(x.Name, y.Name))
	}) {
		slices.Sort(lines[p])
		for _, line := range lines[p] {
			_, _ = fmt.Fprintf(out, "%s:%s = %s\n", p.Vendor, p.Name, line)
		}
	}
	return len(wrong) > 0
}
