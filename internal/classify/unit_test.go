package classify

import "testing"

func TestUnitModel(t *testing.T) {
	t.Parallel()
	const extreme = "1.3.6.1.4.1.1916.2.9999"
	for _, tc := range []struct{ id, model, description, name, part string }{
		{extreme, "800999-00-01", "X000-24t", "X000-24t", "800999-00-01"},
		{extreme, "800999-00-01", "X000-48t", "X000-48t", "800999-00-01"},
		{extreme, "800999-00-01", "X000-24x-1q-2c", "X000-24x-1q-2c", "800999-00-01"},
		{extreme, "800999-00", "0000-16P-4XE-SwitchEngine", "0000-16P-4XE", "800999-00"},
		{extreme, "800999-00-01", "0000-24P-8XE", "0000-24P-8XE", "800999-00-01"},
		{extreme, "800999-00-01", "Switch", "", "800999-00-01"},
		{extreme, "800999-00-01", "10 Gbps Ethernet Port", "", "800999-00-01"},
		{extreme, "X000V-48x", "anything 1", "X000V-48x", ""},
		{extreme, "", "X000V-48x", "", ""},
		{"1.3.6.1.4.1.32473.1", "800999-00-01", "X000V-48x", "800999-00-01", ""},
	} {
		if name, part := UnitModel(tc.id, tc.model, tc.description); name != tc.name || part != tc.part {
			t.Errorf("%q, %q: %q and %q, want %q and %q", tc.model, tc.description, name, part, tc.name, tc.part)
		}
	}
}
