package mayuse

import "testing"

// Gear that has proved itself goes on while somebody claims its address, and then the login is only for the engine that has
// signed. Otherwise it's for whichever is there: some make up another one whenever they start.
func TestOnlyTheEngineThatHasSigned(t *testing.T) {
	t.Parallel()
	proved := func(change func(*Asked)) Device {
		return Device{Engine: []byte("engine"), Asked: with(found(), func(a *Asked) { a.Proven = true; change(a) })}
	}
	for name, test := range map[string]struct {
		device Device
		only   bool
	}{
		"nobody else says so":              {proved(func(*Asked) {}), false},
		"two have the address":             {proved(func(a *Asked) { a.Contested = true }), true},
		"nobody knows who has it":          {proved(func(a *Asked) { a.Unsettled = true }), true},
		"an eye says that it's its own":    {proved(func(a *Asked) { a.OurOwn = true }), true},
		"it's a virtual one":               {proved(func(a *Asked) { a.OurOwn, a.Virtual = true, true }), false},
		"by hand, on a router with an eye": {proved(func(a *Asked) { a.ByHand, a.OurOwn = true, true }), false},
	} {
		if got := test.device.Only().Engine != nil; got != test.only || test.device.Claimed() != test.only {
			t.Errorf("%s: only for the engine: %v, and claimed: %v, want %v", name, got, test.device.Claimed(), test.only)
		}
	}
}

// A device's own login goes to another engine only while an approved MAC address is seen there.
func TestOwnLoginStaysWithItsEngine(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		byHand, proven, strange, only bool
	}{
		"its MAC address is seen there":  {true, true, false, false},
		"it isn't":                       {true, true, true, true},
		"nobody has signed yet":          {true, false, true, false},
		"a network's login, by its rule": {false, true, true, false},
	} {
		d := Device{Engine: []byte("engine"), Strange: test.strange, Asked: with(found(), func(a *Asked) { a.ByHand, a.Proven = test.byHand, test.proven })}
		if got := d.Only().Engine != nil; got != test.only {
			t.Errorf("%s: only for the engine: %v, want %v", name, got, test.only)
		}
	}
}
