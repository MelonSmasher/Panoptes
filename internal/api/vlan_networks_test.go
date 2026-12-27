package api

import "testing"

func TestVLANOfAnInterface(t *testing.T) {
	t.Parallel()
	names := map[int]string{4001: "xlink", 30: "acme", 7: "twice", 8: "twice", 9: "two words"}
	for iface, want := range map[string]int{
		"xlink rtif(198.51.100.18/29)": 4001, "two words rtif(192.0.2.1/24)": 9,
		"rtif(198.51.100.18/29)": 0, "other rtif(198.51.100.18/29)": 0, "twice rtif(198.51.100.18/29)": 0, "Xlink rtif(198.51.100.18/29)": 0,
		"Vlan30": 30, "Vl30": 30, "vlan-30": 30, "VLAN 30": 30, "Vlan-interface30": 30, "irb.30": 30, "br30": 30, "eth1.40": 40, "ve 30": 0,
		"xlink": 0, "": 0, "eth0": 0, "vlan": 0, "Vlan0": 0, "Vlan4095": 0, "Level30": 0, "1/30": 0,
	} {
		if got := vlanByName(iface, names); got != want {
			t.Errorf("%q is in VLAN %d, want %d", iface, got, want)
		}
	}
}
