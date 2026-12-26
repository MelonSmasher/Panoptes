package main

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// both is a CVE in which the vendor ends a product at one version, and the NVD its product at another.
func both(n int, maker, product, end, nvd, nvdEnd string) *feed.CVE {
	return &feed.CVE{
		ID:         fmt.Sprintf("CVE-2026-%04d", n),
		Statements: []vendor.Statement{{Vendor: maker, Product: product, Versions: []vendor.Version{{Version: "1.0", LessThan: end, Status: "affected"}}}},
		Configurations: []match.Configuration{{Nodes: []match.Node{{Criteria: []match.Criterion{
			{Vulnerable: true, Criteria: "cpe:2.3:o:" + nvd + ":*:*:*:*:*:*:*:*", EndExcluding: nvdEnd},
			{Vulnerable: false, Criteria: "cpe:2.3:h:example:box:-:*:*:*:*:*:*:*", EndExcluding: end},
		}}}}},
	}
}

func TestProposals(t *testing.T) {
	t.Parallel()
	e := evidence{}
	n := 0
	add := func(times int, maker, product, end, nvd, nvdEnd string) {
		for range times {
			n++
			e.add(both(n, maker, product, end, nvd, nvdEnd))
		}
	}
	add(3, "Example, Inc.", "Example OS", "v2.5", "example:example_os", "2.5")
	add(2, "Example, Inc.", "Rare", "2.5", "example:rare", "2.5") // too few
	// It looks the same, and the versions are never the same.
	add(9, "Example, Inc.", "Other", "2.5", "example:other", "3.0")
	// Two products are in there as often as each other.
	add(3, "Example, Inc.", "Suite", "2.5", "example:one", "2.5")
	add(3, "Example, Inc.", "Suite", "2.5", "example:two", "2.5")
	add(5, "n/a", "Thing", "2.5", "example:thing", "2.5") // nobody says whose it is
	// The list has these: one is right, and the other one isn't, by what's here.
	add(4, "F5", "NGINX", "1.25.3", "nginx:nginx", "1.25.3")
	add(4, "Samba", "Samba", "4.5", "example:samba", "4.5")

	var out strings.Builder
	if !e.write(&out, "") {
		t.Error("it doesn't say that a name in the list is wrong")
	}
	want := "The list says samba:samba, and the evidence says example:samba: samba ; samba   (4 of 4 CVEs, such as CVE-2026-0033)\n" +
		"example:example_os = example inc ; example os   (3 of 3 CVEs, such as CVE-2026-0003)\n"
	if out.String() != want {
		t.Errorf(" got %s\nwant %s", out.String(), want)
	}

	out.Reset()
	if e.write(&out, "example_os") || !strings.HasPrefix(out.String(), "example:example_os = ") || strings.Count(out.String(), "\n") != 1 {
		t.Errorf("only for one product, it writes %s", out.String())
	}
	if _, err := run(nil, "", &out); err == nil {
		t.Error("without a file, there's no error")
	}
}

// Lines of the notices with the mark "swapped" only count until the NVD has put it right. Whoever reads its files hears of that.
func TestLinesThatHaveServed(t *testing.T) {
	t.Parallel()
	file := func(criteria string) string {
		name := filepath.Join(t.TempDir(), "2026.json.gz")
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		_, err := fmt.Fprintf(z, `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE","version":"2.0","timestamp":"2026-12-25T00:00:00.000","vulnerabilities":[{"cve":{"id":"CVE-2026-27880",
			"published":"2026-03-26T00:00:00.000","lastModified":"2026-07-15T00:00:00.000","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"x"}],"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[%s]}]}]}}]}`, criteria)
		if err := errors.Join(err, z.Close(), os.WriteFile(name, b.Bytes(), 0o600)); err != nil {
			t.Fatal(err)
		}
		return name
	}
	between := func(ends ...string) string {
		var list []string
		for i := 0; i < len(ends); i += 2 {
			list = append(list, fmt.Sprintf(`{"vulnerable":true,"criteria":"cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*","versionStartIncluding":%q,"versionEndExcluding":%q}`, ends[i], ends[i+1]))
		}
		return strings.Join(list, ",")
	}
	for what, tt := range map[string]struct{ criteria, want string }{
		"as it was": {between("12.1.10", "12.2.0", "12.2.8", "12.3.0", "12.3.6", "12.4.0"), ""},
		"put right": {between("12.1.0", "12.1.10", "12.2.0", "12.2.8", "12.3.0", "12.3.6", "12.4.0", "12.4.2"), "The NVD has put CVE-2026-27880 right, so its lines in internal/vulns/match/notices.txt can go.\n"},
		"in part":   {between("12.1.0", "12.1.10", "12.2.8", "12.3.0"), ""},
	} {
		var out strings.Builder
		if _, err := run([]string{file(tt.criteria)}, "", &out); err != nil || out.String() != tt.want {
			t.Errorf("%s: it says %q (%v), want %q", what, out.String(), err, tt.want)
		}
	}
}
