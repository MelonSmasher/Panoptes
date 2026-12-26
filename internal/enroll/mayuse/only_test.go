package mayuse

import (
	"net"
	"testing"
)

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

// An eye that looks who has the address is always told which engine has signed, and which MAC addresses are the device's: whether or not
// anybody knows that two have the address. An older one is told what it was told before.
func TestTiedToTheDevice(t *testing.T) {
	t.Parallel()
	own := []net.HardwareAddr{{0, 0, 0x5e, 0, 0x53, 1}}
	for name, test := range map[string]struct {
		asks, tied bool
		change     func(*Asked)
	}{
		"nobody else says so":    {true, true, func(*Asked) {}},
		"by hand":                {true, true, func(a *Asked) { a.ByHand = true }},
		"without encryption":     {true, true, func(a *Asked) { a.ByHand, a.Login = true, V3Open }},
		"two have the address":   {true, true, func(a *Asked) { a.Contested = true }},
		"over SNMPv2c":           {true, false, func(a *Asked) { a.ByHand, a.Login = true, V2C }},
		"it may not have it":     {true, false, func(a *Asked) { a.Excluded = true }},
		"an older eye":           {false, false, func(*Asked) {}},
		"an older eye, disputed": {false, false, func(a *Asked) { a.Contested = true }},
	} {
		d := Device{Engine: []byte("engine"), OwnMACs: own, Asks: test.asks, Asked: with(found(), func(a *Asked) { a.Proven = true; test.change(a) })}
		if is := d.Only(); is.Tied != test.tied || test.tied != (len(is.Own) == 1) || test.tied && string(is.Engine) != "engine" {
			t.Errorf("%s: %+v", name, is)
		}
	}
	// It's back after weeks of silence, and nobody has read it since. Which engine it had is only known from then.
	for asks, want := range map[bool]Only{true: {Engine: []byte("last"), Tied: true, Own: own}, false: {Engine: []byte("last")}} {
		if is := (Device{Last: []byte("last"), OwnMACs: own, Asks: asks, Asked: with(found(), func(a *Asked) { a.ByHand = true })}).Only(); !is.Equal(want) {
			t.Errorf("it's back, and its eye asks who's there: %t: %+v, want %+v", asks, is, want)
		}
	}
	if a, b := (Only{Tied: true, Own: own}), (Only{Tied: true}); a.Equal(b) || b.Equal(Only{}) || !a.Equal(a) {
		t.Error("what an eye has to be told anew isn't told apart")
	}
}

// A device is read over SNMPv2c until it has answered to its new login, which is one for SNMPv3. That one is tied to the device from its first message
// on. The community string is for the approved MAC addresses all the while.
func TestTheNewLoginIsTiedToo(t *testing.T) {
	t.Parallel()
	v3, v2c, macs := V3, V2C, []net.HardwareAddr{{0, 0, 0x5e, 0, 0x53, 1}}
	byHand := func(a *Asked) { a.ByHand, a.Network, a.Login = true, nil, V2C }
	for name, test := range map[string]struct {
		asks   bool
		next   *Version
		change func(*Asked)
		want   Only
	}{
		"to SNMPv3":                              {true, &v3, func(*Asked) {}, Only{Tied: true, Own: macs, MACs: macs}},
		"the string is kept back":                {true, &v3, func(a *Asked) { a.NoApprovedMAC = true }, Only{Tied: true, Own: macs}},
		"two have the address, so both are":      {true, &v3, func(a *Asked) { a.Contested = true }, Only{}},
		"to another string":                      {true, &v2c, func(*Asked) {}, Only{MACs: macs}},
		"an older eye doesn't know what tied is": {false, &v3, func(*Asked) {}, Only{MACs: macs}},
	} {
		d := Device{MACs: macs, OwnMACs: macs, Asks: test.asks, Next: test.next, Asked: with(found(), func(a *Asked) { byHand(a); test.change(a) })}
		if got := d.Only(); !got.Equal(test.want) {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
	}
}

// A device has never signed, and sweeps have seen two that have its address. One of them can be silent just when the eye asks who has it. So that
// the eye asks doesn't take the place of what the server knows: the login isn't even in its config before that's over.
func TestTheEyesQuestionComesOnTop(t *testing.T) {
	t.Parallel()
	for name, asked := range map[string]Asked{
		"by hand":              with(found(), func(a *Asked) { a.ByHand, a.Network = true, nil }),
		"because of a network": found(),
	} {
		for want, change := range map[Reason]func(*Asked){
			Contested:       func(a *Asked) { a.Contested = true },
			ContestedSilent: func(a *Asked) { a.ContestedSilent = true },
		} {
			d := Device{Asks: true, Asked: with(asked, change)}
			if why := May(d.Asked); why != want || !d.Only().Equal(Only{}) {
				t.Errorf("%s, and two have the address: it's %q, for %+v, want %q", name, why, d.Only(), want)
			}
		}
		if d := (Device{Asks: true, Asked: asked}); May(d.Asked) != Yes || !d.Only().Equal(Only{Tied: true}) {
			t.Errorf("%s, once that's over: it's %q, for %+v", name, May(d.Asked), d.Only())
		}
	}
}

// What somebody has approved comes first, and there are never more than an eye takes.
func TestOwnMACs(t *testing.T) {
	t.Parallel()
	mac := func(n byte) net.HardwareAddr { return net.HardwareAddr{0, 0, 0x5e, 0, 0x53, n} }
	var many []net.HardwareAddr
	for n := range byte(10) {
		many = append(many, mac(n))
	}
	got := ownOrApproved(many, []net.HardwareAddr{mac(99), mac(3)})
	if len(got) != maxOwnMACs || got[len(got)-1].String() != mac(99).String() || got[0].String() != mac(0).String() {
		t.Errorf("they are %v", got)
	}
}
