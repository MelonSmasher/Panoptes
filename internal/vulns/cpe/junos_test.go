package cpe

import "testing"

// Juniper's versions, each older than the next one. A device says the build as well, and Evolved ends in "-EVO".
func TestJunosInOrder(t *testing.T) {
	t.Parallel()
	list := []string{"22.4R3-S9", "23.2", "23.2R1", "23.2R1.14", "23.2R1-S1", "23.2R1-S1.5", "23.2R1-S2", "23.2R1-S2.3", "23.2R1-S10.1", "23.2R2", "23.2R2.21", "23.2R2-S1", "23.4R1.9", "23.4R2", "23.4X100-D10", "23.4X100-D10.5", "23.4X100-D10-S1", "23.4X100-D10-S1.2", "23.4X100-D20", "24.2-R1.10", "24.2R1-S1"}
	for _, p := range []Product{junos, evolved} {
		for i, a := range list {
			for j, b := range list {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				for _, end := range []string{"", "-EVO"} {
					if got := ParseVersion(p, a+end).Compare(ParseVersion(p, b)); got != want {
						t.Errorf("%s: %s%s compared with %s is %d, want %d", p.Name, a, end, b, got, want)
					}
				}
			}
		}
	}
}
