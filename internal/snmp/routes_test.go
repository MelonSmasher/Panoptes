package snmp

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Where a router sends what isn't for its own networks is in one of three tables. Reading that takes a request or
// two, however long the tables are, and nothing about it makes a run incomplete.
func TestDefaultRoutes(t *testing.T) {
	t.Parallel()
	const (
		own   = ".1.3.6.1.2.1.4.20.1.2.192.0.2.1 = INTEGER: 30\n.1.3.6.1.2.1.4.20.1.3.192.0.2.1 = IpAddress: 255.255.255.0\n"
		old   = ".1.3.6.1.2.1.4.21.1."
		cidr  = ".1.3.6.1.2.1.4.24.4.1.5."
		newer = ".1.3.6.1.2.1.4.24.7.1.7."
	)
	var many strings.Builder
	for i := range 3000 {
		fmt.Fprintf(&many, "%s10.%d.%d.0.255.255.255.0.0.192.0.2.9 = INTEGER: 30\n", cidr, i/256, i%256)
	}
	for name, tt := range map[string]struct {
		walk string
		want []string
	}{
		"the newest table":      {newer + "1.4.0.0.0.0.0.2.0.0.1.4.198.51.100.1 = INTEGER: 2\n" + newer + "1.4.192.0.2.0.24.2.0.0.0.0 = INTEGER: 30\n", []string{"2 198.51.100.1"}},
		"the one before that":   {cidr + "0.0.0.0.0.0.0.0.0.198.51.100.1 = INTEGER: 2\n" + many.String(), []string{"2 198.51.100.1"}},
		"the oldest":            {old + "2.0.0.0.0 = INTEGER: 2\n" + old + "2.192.0.2.0 = INTEGER: 30\n" + old + "7.0.0.0.0 = IpAddress: 198.51.100.1\n" + old + "7.192.0.2.0 = IpAddress: 0.0.0.0\n", []string{"2 198.51.100.1"}},
		"two at once":           {cidr + "0.0.0.0.0.0.0.0.0.198.51.100.1 = INTEGER: 2\n" + cidr + "0.0.0.0.0.0.0.0.0.203.0.113.1 = INTEGER: 3\n", []string{"2 198.51.100.1", "3 203.0.113.1"}},
		"a line to one end":     {cidr + "0.0.0.0.0.0.0.0.0.0.0.0.0 = INTEGER: 7\n", []string{"7 "}},
		"no interface":          {cidr + "0.0.0.0.0.0.0.0.0.198.51.100.1 = INTEGER: 0\n", []string{"0 198.51.100.1"}},
		"only other routes":     {cidr + "10.0.0.0.255.0.0.0.0.192.0.2.9 = INTEGER: 30\n", nil},
		"other routes, and one": {cidr + "10.0.0.0.255.0.0.0.0.192.0.2.9 = INTEGER: 30\n" + old + "2.0.0.0.0 = INTEGER: 2\n", []string{"2 "}},
		"no table":              {"", nil},
		"a next router that's too long to be one": {newer + "1.4.0.0.0.0.0.9.0.0.1.4.198.51.100.1 = INTEGER: 2\n", []string{"2 "}},
		"half of 0.0.0.0/0, as some VPNs have it": {cidr + "0.0.0.0.128.0.0.0.0.198.51.100.9 = INTEGER: 5\n" + cidr + "0.0.0.0.0.0.0.0.0.198.51.100.1 = INTEGER: 2\n", []string{"2 198.51.100.1"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				lines := strings.Split(strings.TrimSpace(own+tt.walk), "\n")
				view, err := snmptest.ParseWalk(strings.NewReader(strings.Join(lines, "\n") + "\n"))
				if err != nil {
					t.Fatal(err)
				}
				s := open(t, testDevice(), testAgent(t, map[string]*snmptest.View{"": view}))
				var c *envelopev1.SnapshotChunk
				err = s.collect(t.Context(), envelopev1.Method_METHOD_SNMP_ADDRESSES, profiles[ProfileStandard], func(x *envelopev1.SnapshotChunk) { c = x })
				if err != nil || !c.GetHeader().GetComplete() || len(c.GetSnmpAddresses().GetAddresses()) != 1 {
					t.Fatalf("the run: %v, %v", c, err)
				}
				var got []string
				for _, r := range c.GetSnmpAddresses().GetDefaultRoutes() {
					hop := ""
					if a, ok := netip.AddrFromSlice(r.GetNextHopIp()); ok {
						hop = a.String()
					}
					got = append(got, fmt.Sprintf("%d %s", r.GetIfIndex(), hop))
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("got %q, want %q", got, tt.want)
				}
			})
		})
	}
}
