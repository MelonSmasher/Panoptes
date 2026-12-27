package senders

import "testing"

func TestSameName(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		typed, name string
		want        bool
	}{
		{"dhcp-02", "DHCP-02", true}, {" dhcp-02 ", "dhcp-02.example.com", true}, {"dhcp-02.example.com", "dhcp-02", true}, {"dhcp-02.example.com.", "dhcp-02.Example.com", true},
		{"dhcp-02.example.com", "dhcp-02.example.net", false}, {"dhcp-02", "dhcp-021", false}, {"dhcp", "dhcp-02", false}, {"", "", false}, {"DHCP East", "east", false}, {"DHCP East", "dhcp east", true},
	} {
		if got := sameName(c.typed, c.name); got != c.want {
			t.Errorf("%q and %q: %v", c.typed, c.name, got)
		}
	}
}
