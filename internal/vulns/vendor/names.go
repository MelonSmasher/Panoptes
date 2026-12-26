package vendor

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

//go:embed names.txt
var list string

type name struct{ vendor, product string }

var names = func() map[name]cpe.Product {
	m, err := parse(list)
	if err != nil {
		panic(err) // the tests read the same list
	}
	return m
}()

// rules goes up when Read or Unread make something else out of the same statements.
const rules = "12"

// Edition stands for what Read makes of a statement. Statements that were read with another one have to be
// read again. They're kept for that. Versions of Panoptes that didn't keep them can't have the same edition as one that
// does, whatever their rules and names are, or one of them could go on with what the other has begun to fetch.
var Edition = func() string {
	sum := sha256.Sum256([]byte("kept\n" + rules + "\n" + list))
	return "vendors-" + hex.EncodeToString(sum[:6])
}()

// nobody are ways to not name the vendor.
var nobody = []string{"", "n a", "na", "none", "unknown", "unspecified"}

// Key is the form in which names are compared: two that have the same mean the same.
func Key(name string) string { return clean(name) }

// Nobody reports whether that's a way to not name anybody, or anything.
func Nobody(name string) bool { return slices.Contains(nobody, clean(name)) }

// general are words that say what kind of thing a product is, and not which one.
var general = strings.Fields(`a and api app application bind browser client cloud cms community core database db dns driver edition
	enterprise firmware for framework ftp gateway http https imap ip kernel library mail manager module mqtt node of open os
	platform plugin portal product project proxy server service smtp snmp software source sql ssh ssl system the tls tool ui
	version web webmail website`)

// anyNumber stands for a number in a name of the list.
const anyNumber = "#"

// parse reads the list. A line is "vendor:product = vendors ; products", with several of each
// separated by "|". Every vendor goes with every product. One with a "!" also counts if nobody has
// named the vendor. A "#" is any number, and a name can have one of them.
func parse(list string) (map[name]cpe.Product, error) {
	m := map[name]cpe.Product{}
	for n, line := range strings.Split(list, "\n") {
		// Only a whole line is a comment, because a "#" in a name is a number.
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		key, rest, ok := strings.Cut(line, " = ")
		vendors, products, ok2 := strings.Cut(rest, " ; ")
		v, p, ok3 := strings.Cut(key, ":")
		if !ok || !ok2 || !ok3 {
			return nil, fmt.Errorf("vendor: line %d of the names isn't one", n+1)
		}
		to := cpe.Product{Vendor: strings.TrimSpace(v), Name: strings.TrimSpace(p)}
		for product := range strings.SplitSeq(products, "|") {
			product, alone := strings.CutSuffix(strings.TrimSpace(product), "!")
			product = cleanBut(product, '#')
			if clean(product) == "" {
				return nil, fmt.Errorf("vendor: line %d of the names has an empty product", n+1)
			}
			if strings.Count(product, anyNumber) > 1 {
				return nil, fmt.Errorf("vendor: line %d of the names: %q has more than one number that can be anything", n+1, product)
			}
			by := []string{}
			for vendor := range strings.SplitSeq(vendors, "|") {
				if strings.Contains(vendor, anyNumber) {
					return nil, fmt.Errorf("vendor: line %d of the names: only a product's name can have a number that changes", n+1)
				}
				if vendor = clean(vendor); slices.Contains(nobody, vendor) {
					return nil, fmt.Errorf("vendor: line %d of the names has a vendor that's nobody", n+1)
				}
				by = append(by, vendor)
			}
			if alone {
				if !slices.ContainsFunc(strings.Fields(product), func(w string) bool { return !slices.Contains(general, w) }) {
					return nil, fmt.Errorf("vendor: line %d of the names: %q could be anything, if nobody says whose it is", n+1, product)
				}
				by = append(by, nobody...)
			}
			for _, vendor := range by {
				from := name{vendor, product}
				if other, there := m[from]; there && other != to {
					return nil, fmt.Errorf("vendor: line %d of the names has %q again, for another product", n+1, from)
				}
				m[from] = to
			}
		}
	}
	return m, nil
}
