package topology

import (
	"fmt"
	"testing"
)

// One host appears in many forwarding tables. The newest entry in each table
// describes the same host, even if older entries have come and gone.
func BenchmarkLocateHistory(b *testing.B) {
	for _, edge := range []bool{true, false} {
		for _, tables := range []int{4, 240} {
			b.Run(fmt.Sprintf("tables=%d/edge=%t", tables, edge), func(b *testing.B) {
				v := site{roles: map[Place]Role{}, leads: map[Place]string{}}
				var history []Run
				for i := 0; i < tables; i++ {
					device := fmt.Sprintf("switch-%d", i)
					if i > 0 || !edge {
						v.roles[Place{device, "p"}] = Uplink
						v.leads[Place{device, "p"}] = "switch-0"
					}
					for end := 100; end > -200; end -= 6 {
						history = append(history, seen(device, "p", 1, end-4, end))
					}
				}
				b.ReportAllocs()
				for b.Loop() {
					Locate(history, v)
				}
			})
		}
	}
}
