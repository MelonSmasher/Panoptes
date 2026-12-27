// Package feed fetches what's publicly known about vulnerabilities, and checks it: CVE records
// from the NVD, the list of exploited vulnerabilities from CISA (KEV), and the scores from FIRST
// that say how likely each one is to be exploited (EPSS).
//
// All of it is somebody else's text. Whatever comes out of here has no control characters, a
// limited length, and links that lead to web pages only.
package feed

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Attributions are what the sources ask for, or what's fair, wherever their data is shown.
var Attributions = []string{
	"Support dates from endoflife.date (MIT, copyright 2020 endoflife.date contributors).",
	"This product uses the NVD API but is not endorsed or certified by the NVD.",
	"Known exploited vulnerabilities are from CISA's KEV catalog, which is in the public domain (CC0 1.0). CISA and DHS don't endorse this product.",
	"EPSS scores are from FIRST: https://www.first.org/epss",
	"Debian package repair data is from the Debian Security Tracker: https://security-tracker.debian.org",
	"Ubuntu vulnerability data is copyright Canonical Ltd., licensed under CC BY-SA 4.0: https://creativecommons.org/licenses/by-sa/4.0/",
	"CVE is a registered trademark of The MITRE Corporation.",
}

const (
	maxDescription = 4000 // characters
	maxLinks       = 50
	maxLink        = 1000 // bytes
	maxText        = 1000 // characters, of anything else
)

// CVE is a record of the NVD.
type CVE struct {
	ID string `json:"id"`
	// Status is the NVD's word for how far it is with the record, such as Analyzed.
	Status      string    `json:"status"`
	Published   time.Time `json:"published"`
	Modified    time.Time `json:"modified"`
	Description string    `json:"description"`
	Score       *Score    `json:"score,omitempty"` // nil: it has none
	CWEs        []string  `json:"cwes,omitempty"`
	Links       []string  `json:"links,omitempty"`
	// Configurations say which software has it. There are none before the NVD has got to it, and
	// none for a CVE that was rejected.
	Configurations []match.Configuration `json:"configurations,omitempty"`
	// Vendor is the same from the vendor, or whoever else gave out the ID, as far as it can be read
	// without guessing. See package vendor.
	Vendor []match.Configuration `json:"vendor,omitempty"`
	// Named are products that whoever gave out the ID says are affected, in a way that can't be read. There are
	// none once the NVD has looked into it.
	Named []vendor.Named `json:"named,omitempty"`
	// Statements are what Vendor and Named are made from: what somebody has written about any product, whether Panoptes knows
	// it or not. With them, new names and rules need no new download.
	Statements []vendor.Statement `json:"statements,omitempty"`
}

// Keep brings the statements into the form in which this program keeps them.
func (c *CVE) Keep() { c.Statements = keep(c.Statements) }

// Read makes of the statements whatever comes out by the rules and names that this program has. Configurations have to be
// there already: once the NVD has looked into it, nobody needs the names of what can't be read.
func (c *CVE) Read() {
	c.Vendor, c.Named = vendor.Read(c.Statements), nil
	if len(c.Configurations) > 0 {
		return
	}
	c.Named = vendor.Unread(c.Statements)
	for i := range c.Named {
		c.Named[i].Says = clean(c.Named[i].Says, maxText)
	}
}

// Score is a CVSS score.
type Score struct {
	Version  string  `json:"version"` // of CVSS, such as 3.1
	Value    float64 `json:"value"`
	Vector   string  `json:"vector"`
	Severity string  `json:"severity"` // critical, high, medium or low
}

// Severity returns the CVE's severity, or "unknown".
func (c *CVE) Severity() string {
	if c.Score == nil {
		return "unknown"
	}
	return c.Score.Severity
}

// MatchHash changes whenever something changes that decides who has the CVE.
func (c *CVE) MatchHash() ([]byte, error) {
	b, err := json.Marshal(append([]match.Configuration{}, c.Configurations...)) // [] and not null
	if err != nil {
		return nil, fmt.Errorf("feed: %s: %w", c.ID, err)
	}
	if len(c.Vendor) > 0 { // most have none, and keep the hash that they've always had
		more, err := json.Marshal(c.Vendor)
		if err != nil {
			return nil, fmt.Errorf("feed: %s: %w", c.ID, err)
		}
		b = append(append(b, '\n'), more...)
	}
	if c.Status == Rejected && len(match.Noticed(c.ID)) > 0 {
		b = append(b, "\nrejected"...) // a maker's notice has said who has it, and that's over
	}
	h := sha256.Sum256(b)
	return h[:], nil
}

// Products returns the products that the CVE can match, in order. Their names are text that a
// database takes.
func (c *CVE) Products() []cpe.Product {
	var list []cpe.Product
	for _, configuration := range slices.Concat(c.Configurations, c.Vendor) {
		for _, node := range configuration.Nodes {
			for _, criterion := range node.Criteria {
				if !criterion.Vulnerable {
					continue
				}
				if n, err := cpe.Parse(criterion.Criteria); err == nil && !n.Key().Pattern() {
					list = append(list, n.Key())
				}
			}
		}
	}
	slices.SortFunc(list, func(a, b cpe.Product) int {
		return cmp.Or(cmp.Compare(a.Vendor, b.Vendor), cmp.Compare(a.Name, b.Name))
	})
	return slices.Compact(list)
}

var validID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)

// Check reports what's wrong with a record that came from a bundle. Those from the NVD are made
// so that it finds nothing.
func (c *CVE) Check() error {
	bad := func(what string) error { return fmt.Errorf("feed: %.40q has %s", c.ID, what) }
	switch {
	case !validID.MatchString(c.ID):
		return bad("a bad ID")
	case c.Status == "" || clean(c.Status, maxText) != c.Status:
		return bad("a bad status")
	case c.Published.IsZero() || c.Modified.IsZero():
		return bad("no dates")
	case clean(c.Description, maxDescription) != c.Description:
		return bad("a bad description")
	case !slices.Equal(webLinks(c.Links), c.Links):
		return bad("links that aren't to web pages")
	}
	for _, w := range c.CWEs {
		if clean(w, maxText) != w {
			return bad("a bad weakness")
		}
	}
	if s := c.Score; s != nil {
		if s.Value < 0 || s.Value > 10 || clean(s.Vector, maxText) != s.Vector || clean(s.Version, maxText) != s.Version ||
			!slices.Contains([]string{"critical", "high", "medium", "low"}, s.Severity) {
			return bad("a bad score")
		}
	}
	for i, n := range c.Named {
		p := cpe.Product{Vendor: n.Vendor, Name: n.Product}
		if n.Vendor == "" || n.Product == "" || p.Pattern() || clean(n.Vendor, maxText) != n.Vendor || clean(n.Product, maxText) != n.Product || clean(n.Says, maxText) != n.Says ||
			slices.ContainsFunc(c.Named[:i], func(o vendor.Named) bool { return o.Vendor == n.Vendor && o.Product == n.Product }) {
			return bad("a bad name of a product")
		}
	}
	if !reflect.DeepEqual(keep(c.Statements), c.Statements) {
		return bad("bad statements")
	}
	b, err := json.Marshal([][]match.Configuration{c.Configurations, c.Vendor})
	if err != nil || bytes.Contains(b, []byte(`\u0000`)) {
		return bad("a bad configuration")
	}
	return nil
}

// clean makes a text safe to keep and to show, and shortens it to a number of characters.
func clean(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r' || r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r):
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > most {
		s = strings.TrimSpace(string([]rune(s)[:most-1])) + "…"
	}
	return s
}

// webLinks returns the links that lead to web pages, each once.
func webLinks(list []string) []string {
	var out []string
	for _, s := range list {
		s = strings.TrimSpace(s)
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || len(s) > maxLink ||
			clean(s, maxLink) != s || strings.ContainsAny(s, " \n\t<>\"") || slices.Contains(out, s) {
			continue
		}
		if out = append(out, s); len(out) == maxLinks {
			break
		}
	}
	return out
}
