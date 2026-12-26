package feed

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Rejected is the status of a CVE that turned out to be none.
const Rejected = "Rejected"

// Page is one answer of the NVD. A question can have many.
type Page struct {
	// Start is the position of the first record among all of them, and Total how many there are.
	Start, Total int
	CVEs         []CVE
	// Skipped are the records that can't be read.
	Skipped []Unread
	// At is the NVD's time.
	At time.Time
}

// Unread is a record that can't be read, and why. If not even its ID can, it's called by its place in
// the list, such as "record 12".
type Unread struct {
	ID  string
	Err error
}

// record is a CVE as the NVD has it, without the parts that nothing here needs.
type record struct {
	ID           string  `json:"id"`
	Published    nvdTime `json:"published"`
	Modified     nvdTime `json:"lastModified"`
	Status       string  `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V40 []metric `json:"cvssMetricV40"`
		V31 []metric `json:"cvssMetricV31"`
		V30 []metric `json:"cvssMetricV30"`
		V2  []metric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Configurations []match.Configuration `json:"configurations"`
	// Affected is what others say, as they've written it. Nothing about it may keep the NVD's own
	// part from being read.
	Affected json.RawMessage `json:"affected"`
}

type metric struct {
	Source string `json:"source"`
	Type   string `json:"type"`
	Data   struct {
		Version  string   `json:"version"`
		Vector   string   `json:"vectorString"`
		Score    *float64 `json:"baseScore"`
		Severity string   `json:"baseSeverity"`
	} `json:"cvssData"`
	Severity string `json:"baseSeverity"` // where version 2 has it
}

// nvdTime is a time in UTC that doesn't say so.
type nvdTime struct{ time.Time }

func (t *nvdTime) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	at, err := time.Parse("2006-01-02T15:04:05.999999999", strings.TrimSuffix(s, "Z"))
	t.Time = at.UTC()
	return err
}

// MaxSkipped is how much of a page can be unreadable. One odd record mustn't keep the others out,
// but if it's more than a few, the format has changed.
const MaxSkipped = 0.01

// ReadPage reads an answer of the NVD's API for CVEs, version 2.0. An answer that's cut short is
// an error.
func ReadPage(r io.Reader) (*Page, error) {
	var page Page
	var format, version string
	var perPage, records int
	var at nvdTime
	seen := map[string]bool{}
	d := json.NewDecoder(r)
	if err := expect(d, json.Delim('{')); err != nil {
		return nil, err
	}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return nil, fmt.Errorf("feed: the NVD's answer: %w", err)
		}
		name, _ := key.(string)
		seen[name] = true
		var into any
		switch name {
		case "resultsPerPage":
			into = &perPage
		case "startIndex":
			into = &page.Start
		case "totalResults":
			into = &page.Total
		case "format":
			into = &format
		case "version":
			into = &version
		case "timestamp":
			into = &at
		case "vulnerabilities":
			// One by one, because a page has tens of megabytes.
			if err := expect(d, json.Delim('[')); err != nil {
				return nil, err
			}
			for d.More() {
				records++
				var raw struct {
					CVE json.RawMessage `json:"cve"`
				}
				if err := d.Decode(&raw); err != nil {
					return nil, fmt.Errorf("feed: the NVD's answer: %w", err)
				}
				c, err := parseRecord(raw.CVE)
				if err != nil {
					page.Skipped = append(page.Skipped, Unread{idOf(raw.CVE, page.Start+records), err})
					continue
				}
				page.CVEs = append(page.CVEs, *c)
			}
			if err := expect(d, json.Delim(']')); err != nil {
				return nil, err
			}
			continue
		default:
			into = new(json.RawMessage)
		}
		if err := d.Decode(into); err != nil {
			return nil, fmt.Errorf("feed: the NVD's answer: %s: %w", clean(name, 40), err)
		}
	}
	if err := expect(d, json.Delim('}')); err != nil {
		return nil, err
	}
	page.At = at.Time
	switch {
	case format != "NVD_CVE" || version != "2.0":
		return nil, fmt.Errorf("feed: the NVD's answer has the format %.40q %.40q, not NVD_CVE 2.0", format, version)
	case !seen["totalResults"] || !seen["startIndex"] || !seen["vulnerabilities"]:
		return nil, errors.New("feed: the NVD's answer is missing something")
	case records != perPage || page.Start < 0 || page.Start+records > page.Total:
		return nil, fmt.Errorf("feed: the NVD's answer has %d records from %d of %d, and says %d", records, page.Start, page.Total, perPage)
	case len(page.Skipped) > max(1, int(float64(records)*MaxSkipped)):
		return nil, fmt.Errorf("feed: %d of %d records can't be read: %w", len(page.Skipped), records, page.Skipped[0].Err)
	}
	return &page, nil
}

func expect(d *json.Decoder, want json.Delim) error {
	got, err := d.Token()
	if err != nil {
		return fmt.Errorf("feed: the NVD's answer: %w", err)
	}
	if got != want {
		return fmt.Errorf("feed: the NVD's answer has %.40q where %s should be", fmt.Sprint(got), want)
	}
	return nil
}

// idOf returns the ID of a record that can't be read otherwise.
func idOf(raw []byte, position int) string {
	var r struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(raw, &r) == nil && validID.MatchString(r.ID) {
		return r.ID
	}
	return fmt.Sprintf("record %d", position)
}

func parseRecord(raw []byte) (*CVE, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("feed: a record: %w", err)
	}
	c := &CVE{ID: r.ID, Status: clean(r.Status, maxText), Published: r.Published.Time, Modified: r.Modified.Time, Score: r.score()}
	for _, d := range r.Descriptions {
		if d.Lang == "en" {
			c.Description = clean(d.Value, maxDescription)
			break
		}
	}
	for _, w := range r.Weaknesses {
		for _, d := range w.Description {
			if v := clean(d.Value, 40); strings.HasPrefix(v, "CWE-") && !slices.Contains(c.CWEs, v) {
				c.CWEs = append(c.CWEs, v)
			}
		}
	}
	var links []string
	for _, l := range r.References {
		links = append(links, l.URL)
	}
	c.Links = webLinks(links)
	if !strings.EqualFold(c.Status, Rejected) {
		c.Configurations = r.Configurations
		c.Statements = statements(r.Affected)
		c.Keep()
		c.Read()
	}
	return c, c.Check()
}

// statements reads what vendors say, one by one. What can't be read is left out.
func statements(raw []byte) (list []vendor.Statement) {
	var sources []struct {
		Data []json.RawMessage `json:"affectedData"`
	}
	if json.Unmarshal(raw, &sources) != nil {
		return nil
	}
	for _, source := range sources {
		for _, one := range source.Data {
			var s vendor.Statement
			if json.Unmarshal(one, &s) == nil {
				list = append(list, s)
			}
		}
	}
	return list
}

// score picks one of a record's scores: from the newest version of CVSS that there is, the NVD's
// own before anybody else's, and then the highest.
func (r *record) score() *Score {
	for _, list := range [][]metric{r.Metrics.V40, r.Metrics.V31, r.Metrics.V30, r.Metrics.V2} {
		list = slices.DeleteFunc(slices.Clone(list), func(m metric) bool {
			return m.Data.Score == nil || *m.Data.Score < 0 || *m.Data.Score > 10
		})
		if len(list) == 0 {
			continue
		}
		best := slices.MaxFunc(list, func(a, b metric) int {
			primary := func(m metric) int {
				if m.Type == "Primary" {
					return 1
				}
				return 0
			}
			return cmp.Or(cmp.Compare(primary(a), primary(b)), cmp.Compare(*a.Data.Score, *b.Data.Score), cmp.Compare(b.Source, a.Source))
		})
		value := *best.Data.Score
		return &Score{
			Version: clean(best.Data.Version, 10), Value: value, Vector: clean(best.Data.Vector, 300),
			Severity: severity(cmp.Or(best.Data.Severity, best.Severity), best.Data.Version, value),
		}
	}
	return nil
}

// severity is the word for a score. Version 2 has no critical.
func severity(word, version string, score float64) string {
	switch word = strings.ToLower(word); word {
	case "critical", "high", "medium", "low":
		return word
	}
	switch {
	case score >= 9 && !strings.HasPrefix(version, "2"):
		return "critical"
	case score >= 7:
		return "high"
	case score >= 4:
		return "medium"
	}
	return "low"
}
