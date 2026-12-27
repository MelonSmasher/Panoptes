package leases

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

// Windows PowerShell makes a text of a list with one address if nobody takes care. That mustn't cost the leases, and "none" isn't "not said".
func TestReadGiven(t *testing.T) {
	t.Parallel()
	network := netip.MustParsePrefix("192.0.2.0/24")
	for raw, want := range map[string]string{
		``:                                      "not said",
		`null`:                                  "not said",
		`{}`:                                    "not said",
		`{"dns": null, "gateways": []}`:         "not said",
		`{"dns": ["192.0.2.53"]}`:               "not said",
		`{"dns": "192.0.2.53", "gateways": []}`: "not said",
		`{"dns": ["dns.example.org"], "gateways": []}`: "not said",
		`{"dns": ["2001:db8::53"], "gateways": []}`:    "not said",
		`"192.0.2.53"`:                "not said",
		`{"dns": [], "gateways": []}`: "[] [] false",
		`{"dns": ["192.0.2.53"], "gateways": ["192.0.2.1"], "some_differ": true}`:           "[192.0.2.53] [192.0.2.1] true",
		`{"dns": ["192.0.2.54", "192.0.2.53", "192.0.2.54"], "gateways": [], "later": [1]}`: "[192.0.2.54 192.0.2.53] [] false",
		`{"dns": ["0.0.0.0", "127.0.0.1", "255.255.255.255"], "gateways": ["169.254.0.1"]}`: "[] [] false",
	} {
		// As it comes: in a post, which stays good either way.
		scope := `{"network": "192.0.2.0/24"` + map[bool]string{true: `, "given": ` + raw}[raw != ""] + `}`
		var p Post
		if err := json.Unmarshal([]byte(`{"scopes": [`+scope+`]}`), &p); err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		got := "not said"
		if g := readGiven(network, p.Scopes[0].Given); g != nil {
			if g.DNS == nil || g.Gateways == nil {
				t.Errorf("%s: a list is nil, and the database takes that for not said", raw)
			}
			got = fmt.Sprint(g.DNS, " ", g.Gateways, " ", g.SomeDiffer)
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
	var many []string
	for i := range 40 {
		many = append(many, fmt.Sprintf(`"198.51.100.%d"`, i+1))
	}
	if g := readGiven(network, json.RawMessage(fmt.Sprintf(`{"dns": [%s], "gateways": []}`, strings.Join(many, ", ")))); g == nil || len(g.DNS) != givenMost {
		t.Error(g)
	}
}
