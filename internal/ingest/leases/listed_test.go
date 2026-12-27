package leases

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestReadExcluded(t *testing.T) {
	t.Parallel()
	for raw, want := range map[string]string{
		``: "not said", `null`: "not said", `{}`: "not said", `"192.0.2.1"`: "not said", `{"from": "192.0.2.1", "to": "192.0.2.3"}`: "not said",
		`[{"from": "192.0.2.3", "to": "192.0.2.1"}]`:    "not said",
		`[{"from": "192.0.2.3"}]`:                       "not said",
		`[{"from": "192.0.2.3", "to": "198.51.100.1"}]`: "not said",
		`[]`: "[] []",
		`[{"from": "192.0.2.1", "to": "192.0.2.3"}, {"from": "192.0.2.9", "to": "192.0.2.9"}]`: "[192.0.2.1 192.0.2.9] [192.0.2.3 192.0.2.9]",
		`[{"from": "192.0.2.9", "to": "192.0.2.9"}, {"from": "192.0.2.1", "to": "192.0.2.3"}]`: "[192.0.2.1 192.0.2.9] [192.0.2.3 192.0.2.9]",
	} {
		firsts, lasts := readExcluded(netip.MustParsePrefix("192.0.2.0/24"), json.RawMessage(raw))
		got := "not said"
		if firsts != nil && lasts != nil {
			got = fmt.Sprint(firsts, lasts)
			got = strings.ReplaceAll(got, "][", "] [")
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
}
