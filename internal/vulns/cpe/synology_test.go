package cpe

import "testing"

// Whoever says only the build may have any update of it. BeeStation OS has none.
func TestUpdatesOfABuild(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		product        Product
		have, from, to string
		some, all      bool
	}{
		{dsm, "9.2.1-92345", "9.2.1", "9.2.1-92345-2", true, false},
		{dsm, "9.2.1-92345-1", "9.2.1", "9.2.1-92345-2", true, true},
		{dsm, "9.2.1-92345-2", "9.2.1", "9.2.1-92345-2", false, false},
		{dsm, "9.2.1-92344", "9.2.1", "9.2.1-92345-2", true, true},
		{dsm, "9.2.1-92345", "9.2.1", "9.2.1-92345", false, false}, // it came with the build
		{dsm, "9.2.1-92345", "9.2.1", "9.2.1-92346", true, true},
		{dsm, "9.2-92222", "9.2.1", "9.2.1-92345-2", false, false},
		{srm, "1.9.1-9111", "1.9", "1.9.1-9111-update_3", true, false},
		{bsm, "1.1-65999", "1.1", "1.1-65999", false, false},
		{bsm, "1.1-65998", "1.1", "1.1-65999", true, true},
	} {
		n := Name{Part: tt.product.Part(), Vendor: tt.product.Vendor, Product: tt.product.Name, Version: tt.have}
		n, err := Parse(n.String())
		if err != nil {
			t.Fatal(err)
		}
		from, to := ParseVersion(tt.product, tt.from), ParseVersion(tt.product, tt.to)
		some, all := n.Normalize().Span().Within(&from, &to, false, true)
		if some != tt.some || all != tt.all {
			t.Errorf("%s %s from %s to before %s: %t and %t, want %t and %t", tt.product.Name, tt.have, tt.from, tt.to, some, all, tt.some, tt.all)
		}
	}
	for version, want := range map[string]bool{"9.2.1-92345-2": true, "9.2-92222": true, "9.2.1": false, "9.2.1-12": false, "9.2.1-92345-beta": false, "9.2.1.4-92345": false} {
		if got := dsm.HasBuild(version); got != want {
			t.Errorf("%s has a build: %t, want %t", version, got, want)
		}
	}
	if (Product{"example", "server"}).HasBuild("9.2.1-92345-2") {
		t.Error("something else has a build of Synology's")
	}
}
