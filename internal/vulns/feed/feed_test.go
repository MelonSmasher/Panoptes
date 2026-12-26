package feed

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// sample is a small part of what a source really answered.
func sample(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestReadPage(t *testing.T) {
	t.Parallel()
	page, err := ReadPage(strings.NewReader(sample(t, "nvd.json")))
	if err != nil {
		t.Fatal(err)
	}
	if page.Start != 0 || page.Total != 5 || len(page.CVEs) != 5 || len(page.Skipped) != 0 || page.At.IsZero() {
		t.Fatalf("the page is %d of %d, with %d records and %v skipped, at %s", page.Start, page.Total, len(page.CVEs), page.Skipped, page.At)
	}
	byID := map[string]CVE{}
	for _, c := range page.CVEs {
		byID[c.ID] = c
	}
	apache := byID["CVE-2021-41773"]
	if apache.Status != "Analyzed" || !strings.HasPrefix(apache.Description, "A flaw was found in a change made to path normalization in Apache HTTP Server 2.4.49") ||
		len(apache.Links) == 0 || apache.Published.Format(time.DateOnly) != "2021-10-05" {
		t.Errorf("the record for Apache is %+v", apache)
	}
	// The NVD's own score of version 3.1, not the other one, and not that of version 2.
	if want := (&Score{"3.1", 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical"}); !cmp.Equal(apache.Score, want) {
		t.Errorf("its score is %+v, want %+v", apache.Score, want)
	}
	if !slices.Contains(apache.Products(), cpe.Product{Vendor: "apache", Name: "http_server"}) {
		t.Errorf("its products are %v", apache.Products())
	}
	// Only what has the vulnerability, and not the hardware that it runs on.
	router := byID["CVE-2018-10561"]
	if got, want := router.Products(), []cpe.Product{{Vendor: "dasannetworks", Name: "gpon_router_firmware"}}; !slices.Equal(got, want) {
		t.Errorf("the router's products are %v, want %v", got, want)
	}
	fresh := byID["CVE-2026-103995"]
	if fresh.Status != "Awaiting Analysis" || len(fresh.Configurations) != 0 || fresh.Score == nil || fresh.Score.Version != "4.0" {
		t.Errorf("the record that nobody has analyzed is %+v", fresh)
	}
}

// answer makes an answer of the NVD out of records.
// Records as the NVD passes them on, with statements of vendors in every form that matters, and what
// they mean for one version of the software. The descriptions are left out.
func TestReadVendors(t *testing.T) {
	t.Parallel()
	page, err := ReadPage(strings.NewReader(sample(t, "vendors.json")))
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]CVE{}
	for _, c := range page.CVEs {
		byID[c.ID] = c
	}
	for _, tt := range []struct{ cve, product, versions string }{
		// Repaired in 1.26.2 and 1.27.1, but only if it was built with a module.
		{"CVE-2024-7347", "f5:nginx", "1.5.12:no 1.24.0:possible 1.26.1:possible 1.26.2:no 1.27.0:possible 1.27.1:no"},
		{"CVE-2025-23419", "f5:nginx", "1.11.3:no 1.24.0:likely 1.26.2:likely 1.26.3:no 1.27.3:likely 1.27.4:no 1.28.0:no"},
		// It names the package, and no product. Red Hat's own packages are none of our business.
		{"CVE-2024-6387", "openbsd:openssh", "8.4p1:no 8.9p1:possible 8.9:likely 9.6:likely 9.8p1:no"},
		{"CVE-2026-137599", "apache:tomcat", "7.0.57:no 7.0.58:likely 9.0.124:likely 9.0.125:no 10.0.5:no 10.1.0:likely 11.0.30:no"},
		{"CVE-2026-137111", "gitlab:gitlab", "18.3.9:no 18.4.0:likely 19.4.12:no 19.5.9:likely 19.6.3:no"},
		{"CVE-2026-126813", "roundcube:webmail", "1.5.9:possible 1.6.20:likely 1.6.21:no 1.7.5:likely 1.7.6:no"},
		{"CVE-2026-126708", "eclipse:mosquitto", "1.6.15:no 2.0.22:likely 2.0.23:no 2.1.2:likely 2.1.3:no"}, //nolint:misspell // that's its name
		// Only "< 8.2.2", although 7.2.11 and others were repaired too.
		{"CVE-2025-46819", "redis:redis", "7.2.11:possible 8.0.4:possible 8.2.1:likely 8.2.2:no"},
		// No repair is known.
		{"CVE-2026-135107", "samba:samba", "3.4.0:no 4.20.0:possible"},
		{"CVE-2026-85400", "typo3:typo3", "14.1.0:no 14.2.0:possible 14.3.6:possible 14.3.7:no"},
		// Microsoft names the year, the line and its newest update. The second one has both lines begin with the year.
		{"CVE-2026-133377", "microsoft:sql_server", "14.0.2150:likely 14.0.2160:no 14.0.3500:likely 14.0.3580:no 15.0.2100:likely 16.0.1100:likely 16.0.1230:no 16.0.4305:likely 16.0.4335:no 17.0.5075:no"},
		{"CVE-2026-47296", "microsoft:sql_server", "14.0.2110:likely 14.0.2120:no 14.0.3530:likely 14.0.3540:no 15.0.2170:likely 15.0.2180:no 15.0.4470:likely 15.0.4480:no"},
		// Oracle writes "8.4.0-8.4.13" as one version.
		{"CVE-2026-114952", "oracle:mysql", "8.0.46:no 8.4.13:likely 8.4.14:no 9.7.4:likely 9.7.5:no"},
		// These are the versions that repaired it.
		{"CVE-2017-12151", "samba:samba", "4.4.15:no 4.4.16:no"},
		// One range in two halves, which would mean everything.
		{"CVE-2020-13354", "gitlab:gitlab", "12.6.0:possible 13.3.8:likely 14.0.0:no"},
	} {
		c, ok := byID[tt.cve]
		if !ok {
			t.Errorf("there's no sample of %s", tt.cve)
			continue
		}
		var got []string
		for one := range strings.FieldsSeq(tt.versions) {
			version, _, _ := strings.Cut(one, ":")
			says := "no"
			if m, ok := match.New(match.Service{CPEs: []string{"cpe:2.3:a:" + tt.product + ":" + version + ":*:*:*:*:*:*:*"}}).Weigh(nil, c.Vendor); ok {
				says = string(m.Confidence)
			}
			got = append(got, version+":"+says)
		}
		if got := strings.Join(got, " "); got != tt.versions {
			t.Errorf("%s:\n got %s\nwant %s", tt.cve, got, tt.versions)
		}
	}
}

// What nobody can compare is kept by its name, as long as the NVD hasn't looked into it either.
func TestNamedOnly(t *testing.T) {
	t.Parallel()
	page, err := ReadPage(strings.NewReader(sample(t, "vendors.json")))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range page.CVEs {
		for _, n := range c.Named {
			got = append(got, fmt.Sprintf("%s %s:%s %q", c.ID, n.Vendor, n.Product, n.Says))
		}
	}
	if want := []string{`CVE-2026-93903 litespeedtech:litespeed_web_server "before 6.3.7 build 1"`}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	const said = `"affected":[{"affectedData":[{"vendor":"F5","product":"NGINX","versions":[{"version":"some \u0007\u202eones ` + "%s" + `","status":"affected"}]}]}]`
	for name, tt := range map[string]struct {
		record string
		want   int
	}{
		"new":             {fmt.Sprintf(`"vulnStatus":"Received",`+said, ""), 1},
		"rejected":        {fmt.Sprintf(`"vulnStatus":"Rejected",`+said, ""), 0},
		"much text":       {fmt.Sprintf(`"vulnStatus":"Received",`+said, strings.Repeat("x", 5000)), 1},
		"the NVD has one": {fmt.Sprintf(`"vulnStatus":"Analyzed","configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:f5:nginx:1.2:*:*:*:*:*:*:*"}]}]}],`+said, ""), 0},
	} {
		page, err := ReadPage(strings.NewReader(answer(0, 1, `{"id":"CVE-2024-10001",`+dates+`,"descriptions":[],`+tt.record+`}`)))
		if err != nil || len(page.CVEs) != 1 {
			t.Fatalf("%s: %v", name, err)
		}
		c := page.CVEs[0]
		if len(c.Named) != tt.want || tt.want == 1 && (!strings.HasPrefix(c.Named[0].Says, "some ones") || utf8.RuneCountInString(c.Named[0].Says) > maxText) {
			t.Errorf("%s: %+v", name, c.Named)
		}
	}
	good := page.CVEs[len(page.CVEs)-1]
	for name, list := range map[string][]vendor.Named{
		"no product": {{Vendor: "f5"}}, "no vendor": {{Product: "nginx"}}, "twice": {{Vendor: "f5", Product: "nginx"}, {Vendor: "f5", Product: "nginx"}},
		"a bell": {{Vendor: "f5", Product: "nginx", Says: "\a"}}, "nul": {{Vendor: "f5", Product: "ng\x00inx"}}, "too much": {{Vendor: "f5", Product: "nginx", Says: strings.Repeat("x", maxText+1)}},
	} {
		c := good
		if c.Named = list; c.Check() == nil {
			t.Errorf("a bundle can have a name with %s", name)
		}
	}
}

// said reads statements that are written like the NVD's.
func said(t *testing.T, list string) (out []vendor.Statement) {
	t.Helper()
	if err := json.Unmarshal([]byte(list), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// What's kept of the statements is clean, and without what nobody can compare. The rest stays, also about
// products that nobody here knows yet.
func TestKeep(t *testing.T) {
	t.Parallel()
	sha := strings.Repeat("0a", 20)
	for name, tt := range map[string]struct{ from, want string }{
		"a product that nobody knows": {`[{"vendor":" Some\u0000 One ","product":"Thing","repo":"https://example.com","cpes":["x"],"platforms":["", "Linux"],"versions":[{"version":"1.2 and\u202e older","status":"affected"}]}]`,
			`[{"vendor":"Some One","product":"Thing","platforms":["","Linux"],"versions":[{"version":"1.2 and older","status":"affected"}]}]`},
		"no product":             {`[{"vendor":"F5","versions":[{"version":"1"}]},{"product":"N/A"},{"vendor":"n/a","product":"-"}]`, `null`},
		"only a package":         {`[{"packageName":"openssh","versions":[{"version":"1"}]}]`, `[{"packageName":"openssh","versions":[{"version":"1"}]}]`},
		"no versions":            {`[{"product":"Thing","defaultStatus":"affected","versions":[]}]`, `[{"product":"Thing","defaultStatus":"affected"}]`},
		"a version named by git": {`[{"product":"Thing","versions":[{"version":"6.0.1","versionType":"git","status":"affected"}]}]`, `[{"product":"Thing","versions":[{"version":"6.0.1","versionType":"git","status":"affected"}]}]`},
		"commits": {`[{"product":"Linux","versions":[{"version":"` + sha + `","lessThan":"` + sha + `","status":"affected","versionType":"git"},{"version":"0","lessThan":"` + sha + `","status":"affected","versionType":"git"},{"version":"` + sha + `","status":"unaffected"},{"version":"6.1","status":"affected"}]}]`,
			`[{"product":"Linux","versions":[{"version":"commit","versionType":"git","status":"affected"},{"version":"commit","versionType":"git","status":"unaffected"},{"version":"6.1","status":"affected"}]}]`},
		"repairs on the way": {`[{"product":"Thing","versions":[{"version":"1","lessThan":"2","changes":[{"at":"1.5","status":"unaffected","more":1}]}]}]`, `[{"product":"Thing","versions":[{"version":"1","lessThan":"2","changes":[{"at":"1.5","status":"unaffected"}]}]}]`},
	} {
		got, err := json.Marshal(keep(said(t, tt.from)))
		if err != nil {
			t.Fatal(err)
		}
		want, err := json.Marshal(said(t, tt.want))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("%s:\n got %s\nwant %s", name, got, want)
		}
	}
	many := vendor.Statement{Product: "Thing"}
	for i := range mostVersions + 5 {
		many.Versions = append(many.Versions, vendor.Version{Version: strconv.Itoa(i), Status: strings.Repeat("x", maxText)})
	}
	if got := keep([]vendor.Statement{many}); len(got) != 1 || len(got[0].Versions) != mostVersions {
		t.Errorf("of too many versions, it keeps %d statements", len(got))
	}
	if got := keep([]vendor.Statement{many, many, many, many, many}); got != nil {
		t.Errorf("of statements that are far too long, it keeps %d", len(got))
	}
}

// Reading what's kept has to give the same as reading what somebody wrote, or the CVEs would change by being read again.
func TestReadingWhatIsKept(t *testing.T) {
	t.Parallel()
	check := func(what string, from []vendor.Statement) {
		t.Helper()
		all := keep(from)
		if again := keep(all); !reflect.DeepEqual(again, all) {
			t.Errorf("%s: keeping it once more gives %+v, not %+v", what, again, all)
		}
		b, err := json.Marshal(all)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := vendor.Read(said(t, string(b))), vendor.Read(from); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: what's kept says %+v, and the whole says %+v", what, got, want)
		}
		if got, want := vendor.Unread(said(t, string(b))), vendor.Unread(all); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: what's kept names %+v, and named %+v before", what, got, want)
		}
	}
	for _, name := range []string{"nvd.json", "vendors.json"} {
		var page struct {
			Vulnerabilities []struct {
				CVE struct {
					ID       string
					Affected json.RawMessage
				}
			}
		}
		if err := json.Unmarshal([]byte(sample(t, name)), &page); err != nil {
			t.Fatal(err)
		}
		for _, v := range page.Vulnerabilities {
			check(v.CVE.ID, statements(v.CVE.Affected))
		}
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	one := func(from ...string) string { return from[rnd.IntN(len(from))] }
	sha := strings.Repeat("b1", 20)
	for i := range 20_000 {
		var list []vendor.Statement
		for range 1 + rnd.IntN(3) {
			s := vendor.Statement{Vendor: one("F5", "n/a", "", "Jenkins Project"), Product: one("NGINX", "nginx ", "n/a", "", "Jenkins", "Other"), Package: one("", "", "nginx"),
				DefaultStatus: one("", "affected", "unaffected", "unknown")}
			for range rnd.IntN(4) {
				v := vendor.Version{Version: one("1.25.0", "1.26", "0", "", "*", sha, "1.25.x", "< 1.27.1", "2.441"), Status: one("affected", "affected", "unaffected", "unknown"),
					Type: one("", "semver", "git", "custom"), LessThan: one("", "1.25.3", "1.27.1", sha, "*"), LessThanOrEqual: one("", "", "", "1.27.0", sha)}
				if rnd.IntN(4) == 0 {
					v.Changes = []vendor.Change{{At: one("1.25.2", sha, "1.26.1"), Status: one("unaffected", "affected")}}
				}
				s.Versions = append(s.Versions, v)
			}
			if rnd.IntN(5) == 0 {
				s.Platforms = []string{one("Linux", "", "ARTPEC", "x86")}
			}
			list = append(list, s)
		}
		if check(fmt.Sprintf("%d: %+v", i, list), list); t.Failed() {
			return
		}
	}
}

// What a vendor writes can't keep the NVD's own part from being read.
func TestBadStatements(t *testing.T) {
	t.Parallel()
	for _, affected := range []string{
		`7`, `[7]`, `{"a":1}`, `[{"affectedData":"x"}]`, `[{"affectedData":[7,{"vendor":7},{"vendor":"F5","product":"NGINX","versions":7}]}]`,
		`[{"affectedData":[{"vendor":"F5","product":"NGINX","versions":[{"version":7}]}]}]`,
	} {
		page, err := ReadPage(strings.NewReader(answer(0, 1, `{"id":"CVE-2024-10001",`+dates+`,"vulnStatus":"Received","descriptions":[],"affected":`+affected+`}`)))
		if err != nil || len(page.CVEs) != 1 || len(page.CVEs[0].Vendor) != 0 {
			t.Errorf("with %s: %v", affected, err)
		}
	}
}

func answer(start, total int, records ...string) string {
	for i, r := range records {
		records[i] = `{"cve":` + r + `}`
	}
	return fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":%d,"totalResults":%d,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-22T08:00:00.000","vulnerabilities":[%s]}`,
		len(records), start, total, strings.Join(records, ","))
}

const dates = `"published":"2024-01-02T03:04:05.678","lastModified":"2024-02-03T04:05:06.789"`

func good(id string) string {
	return fmt.Sprintf(`{"id":%q,%s,"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Example"}]}`, id, dates)
}

func TestReadPageRefuses(t *testing.T) {
	t.Parallel()
	whole := sample(t, "nvd.json")
	many := make([]string, 200)
	for i := range many {
		many[i] = good(fmt.Sprintf("CVE-2024-%d", 10000+i))
	}
	for i := range 3 {
		many[i] = `{"id":"nonsense"}`
	}
	for name, text := range map[string]string{
		"nothing":                       "",
		"a web page":                    "<html></html>",
		"another JSON document":         `{"message":"too many requests"}`,
		"cut short":                     whole[:len(whole)/2],
		"cut short by one byte":         strings.TrimSpace(whole)[:len(strings.TrimSpace(whole))-1],
		"fewer records than it says":    strings.Replace(whole, `"resultsPerPage":5`, `"resultsPerPage":6`, 1),
		"more records than there are":   strings.Replace(whole, `"totalResults":5`, `"totalResults":4`, 1),
		"another version of the format": strings.Replace(whole, `"version":"2.0"`, `"version":"3.0"`, 1),
		"without a total":               strings.Replace(whole, `"totalResults":5,`, ``, 1),
		"three bad records of 200":      answer(0, 200, many...),
	} {
		if page, err := ReadPage(strings.NewReader(text)); err == nil {
			t.Errorf("%s: it returns %d records, want an error", name, len(page.CVEs))
		}
	}
	page, err := ReadPage(strings.NewReader(answer(10, 20, good("CVE-2024-10001"), `{"id":"nonsense"}`)))
	if err != nil || len(page.CVEs) != 1 || len(page.Skipped) != 1 || page.Skipped[0].ID != "record 12" || page.Start != 10 {
		t.Errorf("one bad record: %+v, %v; want it skipped", page, err)
	}
	page, err = ReadPage(strings.NewReader(answer(10, 20, `{"id":"CVE-2024-10002","published":"yesterday"}`)))
	if err != nil || len(page.Skipped) != 1 || page.Skipped[0].ID != "CVE-2024-10002" || page.Skipped[0].Err == nil {
		t.Errorf("one with an ID: %+v, %v; want it skipped", page, err)
	}
}

func TestRecordsAreCleaned(t *testing.T) {
	t.Parallel()
	raw := `{"id":"CVE-2024-10001",` + dates + `,"vulnStatus":"Modified",
		"descriptions":[{"lang":"es","value":"Hola"},{"lang":"en","value":"  A\u0000 bad\u001b[31m one\r\nwith \u202eodd marks  "}],
		"weaknesses":[{"description":[{"value":"CWE-79"},{"value":"NVD-CWE-Other"}]},{"description":[{"value":"CWE-79"}]}],
		"references":[{"url":"https://example.com/a"},{"url":"javascript:alert(1)"},{"url":"http://user:pw@example.com/"},{"url":"ftp://example.com/"},
			{"url":"https://example.com/a"},{"url":"//example.com/"},{"url":"https://example.com/<b>"},{"url":" http://example.org/x?y=z "}],
		"metrics":{"cvssMetricV2":[{"type":"Primary","baseSeverity":"HIGH","cvssData":{"version":"2.0","vectorString":"AV:N","baseScore":9.5}}]}}`
	c, err := parseRecord([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if c.Description != "A bad[31m one\nwith odd marks" {
		t.Errorf("the description is %q", c.Description)
	}
	if want := []string{"https://example.com/a", "http://example.org/x?y=z"}; !slices.Equal(c.Links, want) {
		t.Errorf("the links are %q, want %q", c.Links, want)
	}
	if !slices.Equal(c.CWEs, []string{"CWE-79"}) {
		t.Errorf("the weaknesses are %q", c.CWEs)
	}
	if c.Severity() != "high" {
		t.Errorf("a score of version 2 is %s", c.Severity())
	}
}

// The NVD has a few names with a wildcard in them, where that makes no sense.
func TestProductsWithWildcards(t *testing.T) {
	t.Parallel()
	c := CVE{Configurations: []match.Configuration{{Nodes: []match.Node{{Criteria: []match.Criterion{
		{Vulnerable: true, Criteria: "cpe:2.3:a:wpgeodirectory:events_calendar*:*:*:*:*:*:wordpress:*:*"},
		{Vulnerable: true, Criteria: `cpe:2.3:a:example:c\*:1.*:*:*:*:*:*:*:*`}, // quoted, so it's called that
	}}}}}}
	if got, want := c.Products(), []cpe.Product{{Vendor: "example", Name: "c*"}}; !slices.Equal(got, want) {
		t.Errorf("the products are %q, want %q", got, want)
	}
}

func TestScores(t *testing.T) {
	t.Parallel()
	m := func(kind, source string, score float64, word string) string {
		return fmt.Sprintf(`{"type":%q,"source":%q,"cvssData":{"version":"x","vectorString":"v","baseScore":%v,"baseSeverity":%q}}`, kind, source, score, word)
	}
	for _, test := range []struct {
		name, metrics string
		value         float64
		severity      string
	}{
		{"none", ``, -1, "unknown"},
		{"only others", `"cvssMetricV31":[` + m("Secondary", "b", 5, "MEDIUM") + `,` + m("Secondary", "a", 7.5, "HIGH") + `]`, 7.5, "high"},
		{"the NVD's before a higher one", `"cvssMetricV31":[` + m("Secondary", "b", 9.9, "CRITICAL") + `,` + m("Primary", "a", 5, "MEDIUM") + `]`, 5, "medium"},
		{"the newest version before the NVD's", `"cvssMetricV31":[` + m("Primary", "a", 9.9, "CRITICAL") + `],"cvssMetricV40":[` + m("Secondary", "b", 6.9, "MEDIUM") + `]`, 6.9, "medium"},
		{"no severity", `"cvssMetricV31":[` + m("Primary", "a", 9.1, "") + `]`, 9.1, "critical"},
		{"a severity called none", `"cvssMetricV31":[` + m("Primary", "a", 0, "NONE") + `]`, 0, "low"},
		{"a score that's impossible", `"cvssMetricV40":[` + m("Primary", "a", 11, "HIGH") + `],"cvssMetricV31":[` + m("Primary", "a", 4, "MEDIUM") + `]`, 4, "medium"},
	} {
		c, err := parseRecord([]byte(`{"id":"CVE-2024-10001",` + dates + `,"vulnStatus":"Analyzed","metrics":{` + test.metrics + `}}`))
		if err != nil {
			t.Errorf("%s: %v", test.name, err)
			continue
		}
		value := -1.0
		if c.Score != nil {
			value = c.Score.Value
		}
		if value != test.value || c.Severity() != test.severity {
			t.Errorf("%s: it's %v and %s, want %v and %s", test.name, value, c.Severity(), test.value, test.severity)
		}
	}
}

// A rejected CVE has no configurations, whatever its record says, so nothing can have it.
func TestRejected(t *testing.T) {
	t.Parallel()
	raw := `{"id":"CVE-2024-10001",` + dates + `,"vulnStatus":"%s","configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
		{"vulnerable":true,"criteria":"cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*","matchCriteriaId":"x"}]}]}]}`
	var hashes []string
	for _, status := range []string{"Analyzed", "Modified", "Rejected"} {
		c, err := parseRecord(fmt.Appendf(nil, raw, status))
		if err != nil {
			t.Fatal(err)
		}
		if (len(c.Configurations) == 0) != (status == Rejected) {
			t.Errorf("a CVE that's %s has %d configurations", status, len(c.Configurations))
		}
		h, err := c.MatchHash()
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, string(h))
	}
	if hashes[0] != hashes[1] || hashes[1] == hashes[2] {
		t.Error("the hash should only change with who has the CVE")
	}

	// Without any versions, a rejected one is about nobody, as before. But if a maker's notice says who has it, that's over then.
	for id, changes := range map[string]bool{"CVE-2024-10001": false, "CVE-2023-46272": true} {
		before, err1 := (&CVE{ID: id, Status: "Analyzed"}).MatchHash()
		after, err2 := (&CVE{ID: id, Status: Rejected}).MatchHash()
		if err1 != nil || err2 != nil || bytes.Equal(before, after) == changes {
			t.Errorf("%s is rejected, and the hash changes: %t, want %t (%v, %v)", id, !bytes.Equal(before, after), changes, err1, err2)
		}
	}
}

func TestReadKEV(t *testing.T) {
	t.Parallel()
	whole := sample(t, "kev.json")
	k, err := ReadKEV(strings.NewReader(whole))
	if err != nil {
		t.Fatal(err)
	}
	if k.Version != "2026.12.18" || len(k.Entries) != 3 || k.Released.Format(time.DateOnly) != "2026-12-18" {
		t.Errorf("the catalog is %+v", k)
	}
	i := slices.IndexFunc(k.Entries, func(e Exploit) bool { return e.ID == "CVE-2021-41773" })
	if i < 0 || k.Entries[i].Added.Format(time.DateOnly) != "2021-11-03" || k.Entries[i].Name == "" || k.Entries[i].Action == "" {
		t.Errorf("the entry for Apache is number %d of %+v", i, k.Entries)
	}
	for name, text := range map[string]string{
		"nothing":            "",
		"cut short":          whole[:len(whole)/2],
		"another count":      strings.Replace(whole, `"count": 3`, `"count": 4`, 1),
		"no count":           strings.Replace(whole, `"count": 3,`, ``, 1),
		"a bad ID":           strings.Replace(whole, "CVE-2021-41773", "CVE-x", 1),
		"one ID twice":       strings.Replace(whole, "CVE-2021-41773", "CVE-2018-10561", 1),
		"a bad date":         strings.Replace(whole, `"dateAdded": "2021-11-03"`, `"dateAdded": "yesterday"`, 1),
		"more after the end": whole + "{}",
		"no entries":         `{"catalogVersion":"1","dateReleased":"2026-12-18T00:00:00Z","count":0,"vulnerabilities":[]}`,
	} {
		if text == whole {
			t.Fatalf("%s: the sample has nothing to replace", name)
		}
		if k, err := ReadKEV(strings.NewReader(text)); err == nil {
			t.Errorf("%s: it returns %d entries, want an error", name, len(k.Entries))
		}
	}
}

func TestReadEPSS(t *testing.T) {
	t.Parallel()
	whole := sample(t, "epss.csv")
	e, err := ReadEPSS(strings.NewReader(whole))
	if err != nil {
		t.Fatal(err)
	}
	if e.Model != "v2026.06.15" || e.Day.Format(time.DateOnly) != "2026-12-21" || len(e.Scores) != 4 || e.Scores[0] != (Probability{"CVE-2011-2523", 0.97675, 0.99904}) {
		t.Errorf("the scores are %+v", e)
	}
	top, rest, _ := strings.Cut(whole, "\n")
	for name, text := range map[string]string{
		"nothing":          "",
		"no comment":       rest,
		"no date":          "#model_version:v1\n" + rest,
		"no scores":        top + "\ncve,epss,percentile\n",
		"other columns":    strings.Replace(whole, "cve,epss,percentile", "cve,percentile,epss", 1),
		"a line cut short": strings.TrimSpace(whole) + "\nCVE-2024-10001,0.1",
		"a bad number":     whole + "CVE-2024-10001,much,0.1\n",
		"not a number":     whole + "CVE-2024-10001,NaN,0.1\n",
		"over 1":           whole + "CVE-2024-10001,1.1,0.1\n",
		"below 0":          whole + "CVE-2024-10001,-0.1,0.1\n",
		"one CVE twice":    whole + "CVE-2011-2523,0.1,0.1\n",
		"a bad ID":         whole + "CVE-1,0.1,0.1\n",
		"a very long line": whole + strings.Repeat("x", 5000) + "\n",
	} {
		if e, err := ReadEPSS(strings.NewReader(text)); err == nil {
			t.Errorf("%s: it returns %d scores, want an error", name, len(e.Scores))
		}
	}
}

func TestLimited(t *testing.T) {
	t.Parallel()
	for size, want := range map[int]error{9: nil, 10: nil, 11: errTooLong, 5000: errTooLong} {
		b, err := io.ReadAll(&limited{r: strings.NewReader(strings.Repeat("x", size)), left: 10})
		if !errors.Is(err, want) || len(b) > 10 {
			t.Errorf("reading %d of at most 10 bytes returns %d and %v, want %v", size, len(b), err, want)
		}
	}
}

func FuzzReadPage(f *testing.F) {
	f.Add(answer(0, 1, good("CVE-2024-10001")))
	f.Add(answer(0, 1, `{"id":"CVE-2024-10002",`+dates+`,"vulnStatus":"Modified","descriptions":[{"lang":"en","value":"x"}],"references":[{"url":"http://a.b"}],
		"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"version":"3.1","vectorString":"v","baseScore":9.8,"baseSeverity":"HIGH"}}]},
		"configurations":[{"operator":"AND","nodes":[{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":true,
		"criteria":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*","versionStartIncluding":"2.4.0","versionEndExcluding":"2.4.50"}]}]}]}`))
	f.Add(answer(0, 1, `{"id":"CVE-2025-26967",`+dates+`,"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"x"}],"configurations":[{"nodes":[{"operator":"OR","negate":false,
		"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:wpgeodirectory:events_calendar*:*:*:*:*:*:wordpress:*:*"}]}]}]}`))
	f.Fuzz(func(t *testing.T, text string) {
		page, err := ReadPage(strings.NewReader(text))
		if err != nil {
			return
		}
		for _, c := range page.CVEs {
			if err := c.Check(); err != nil {
				t.Errorf("a record that's fine isn't: %v", err)
			}
			for _, p := range c.Products() {
				if s := p.Vendor + p.Name; !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
					t.Errorf("no database takes the product %q", s)
				}
			}
			// What a bundle passes on has to come out the same.
			b, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			var again CVE
			if err := json.Unmarshal(b, &again); err != nil {
				t.Fatal(err)
			}
			h1, err1 := c.MatchHash()
			h2, err2 := again.MatchHash()
			if err := errors.Join(err1, err2, again.Check()); err != nil || !slices.Equal(h1, h2) {
				t.Errorf("%s isn't the same after it's been in a bundle (%v)", c.ID, err)
			}
			match.New(match.Service{CPEs: []string{"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"}}).Evaluate(c.Configurations)
		}
	})
}
