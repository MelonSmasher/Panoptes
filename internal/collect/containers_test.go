package collect

import "testing"

func TestLeadsToContainers(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		kind string
		want bool
	}{
		"docker0": {"bridge", true}, "br-0123456789ab": {"bridge", true}, "veth1a2b": {"veth", true},
		"br0": {"bridge", false}, "br-lan": {"bridge", false}, "docker0.30": {"vlan", false}, "eth0": {"device", false},
	} {
		if got := LeadsToContainers(name, test.kind); got != test.want {
			t.Errorf("%s, a %s: %v", name, test.kind, got)
		}
	}
}
