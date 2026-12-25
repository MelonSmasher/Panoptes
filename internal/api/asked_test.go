package api

import (
	"slices"
	"testing"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

func TestAskedCVEs(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"port:22":             nil,
		"vuln.kev:true":       nil,
		"-vuln:CVE-2024-0001": nil, // whoever is found doesn't have it
		"vuln:CVE-2024-0002 port:22 vuln.confidence:likely":                                     {"CVE-2024-0002"},
		"vuln:cve-2024-0002,CVE-2024-0001":                                                      {"CVE-2024-0002", "CVE-2024-0001"},
		"vuln:CVE-2024-0002 port:22 OR vuln:CVE-2024-0001 port:80 OR vuln:CVE-2024-0002 port:1": {"CVE-2024-0002", "CVE-2024-0001"},
	} {
		q := query.Parse(text, query.Options{Phase: indexer.Phase})
		if q.Err() != nil {
			t.Fatalf("%s: %v", text, q.Err())
		}
		if got := askedCVEs(q); !slices.Equal(got, want) {
			t.Errorf("%s asks for %q, want %q", text, got, want)
		}
	}
}
