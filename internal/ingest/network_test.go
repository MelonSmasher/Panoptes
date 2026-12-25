package ingest

import (
	"testing"
	"time"
)

func TestSchedulesOfInterfaces(t *testing.T) {
	t.Parallel()
	n := &network{schedules: []scheduleRow{
		{"a", "east", "vlan30", "ipv6_probe", 30 * time.Minute},
		{"b", "east", "vlan30", "ipv6_probe", 10 * time.Minute},
		{"b", "east", "vlan30", "neighbor_table", 5 * time.Minute},
		{"c", "east", "vlan31", "ipv6_probe", time.Minute},
		{"d", "west", "vlan30", "ipv6_probe", 2 * time.Minute},
		{"e", "east", "", "ip_sweep", time.Hour},
	}}
	for _, tt := range []struct {
		eye, iface, method string
		want               time.Duration
	}{
		{"east", "vlan30", "ipv6_probe", 10 * time.Minute},
		{"east", "vlan30", "neighbor_table", 5 * time.Minute},
		{"east", "vlan31", "neighbor_table", 0},
		{"west", "vlan30", "ipv6_probe", 2 * time.Minute},
		{"north", "vlan30", "ipv6_probe", 0},
	} {
		if got := n.interfaceEvery(tt.eye, tt.iface, tt.method); got != tt.want {
			t.Errorf("%s on %s of %s runs every %s, want %s", tt.method, tt.iface, tt.eye, got, tt.want)
		}
	}
	if got := n.rangeEvery("a", "ipv6_probe"); got != 30*time.Minute {
		t.Errorf("range a is probed every %s", got)
	}
	if got := n.rangeEvery("a", "arp_sweep"); got != 0 {
		t.Errorf("range a is swept every %s, but it isn't on any schedule", got)
	}
}
