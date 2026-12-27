package mayuse

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// found is gear in a management network that's read by itself, and byHand a device that somebody has added.
func found() Asked {
	return Asked{Login: V3, Port: Port, Network: &Network{HasLogin: true, HasEye: true}, EyeLetIn: true, EyeSaysWhere: true, Marked: true}
}

func byHand() Asked { return Asked{Login: V2C, Port: 10161, ByHand: true, EyeLetIn: true} }

func with(a Asked, change func(*Asked)) Asked {
	if a.Network != nil {
		n := *a.Network
		a.Network = &n
	}
	change(&a)
	return a
}

func TestMay(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		asked Asked
		want  Reason
	}{
		"nothing is known":                           {Asked{}, NotLetIn},
		"gear that's found":                          {found(), Yes},
		"a device that somebody has added":           {byHand(), Yes},
		"an eye that nobody has let in":              {with(found(), func(a *Asked) { a.EyeLetIn = false }), NotLetIn},
		"the same, for one that was added":           {with(byHand(), func(a *Asked) { a.EyeLetIn = false }), NotLetIn},
		"the eye can't get there":                    {with(found(), func(a *Asked) { a.Unreachable = "it's in another address space" }), Unreachable},
		"excluded":                                   {with(found(), func(a *Asked) { a.Excluded = true }), Excluded},
		"another of its addresses is excluded":       {with(found(), func(a *Asked) { a.ExcludedOther = true }), ExcludedOther},
		"it is, and it has proved itself":            {with(found(), func(a *Asked) { a.ExcludedOther, a.Proven = true, true }), ExcludedOther},
		"it is, and somebody has added it":           {with(byHand(), func(a *Asked) { a.ExcludedOther = true }), Yes},
		"excluded, though somebody has added it":     {with(byHand(), func(a *Asked) { a.Excluded = true }), Excluded},
		"somebody has deleted it":                    {with(found(), func(a *Asked) { a.Deleted, a.Pressed, a.Proven = true, true, true }), Deleted},
		"somebody has added it by hand since":        {with(byHand(), func(a *Asked) { a.Deleted = true }), Yes},
		"its login is from before the backup":        {with(found(), func(a *Asked) { a.OldLogin, a.Proven = true, true }), OldLogin},
		"the same login, for one that was added":     {with(byHand(), func(a *Asked) { a.OldLogin = true }), OldLogin},
		"an eye's own address":                       {with(found(), func(a *Asked) { a.OurOwn = true }), OurOwn},
		"a virtual gateway's":                        {with(found(), func(a *Asked) { a.Virtual = true }), Virtual},
		"nobody knows who's there":                   {with(found(), func(a *Asked) { a.Unsettled = true }), Unsettled},
		"two have it":                                {with(found(), func(a *Asked) { a.Contested = true }), Contested},
		"two had it, eye went silent":                {with(found(), func(a *Asked) { a.ContestedSilent = true }), ContestedSilent},
		"two had it, eye went silent, and proved v3": {with(found(), func(a *Asked) { a.ContestedSilent, a.Proven = true, true }), Yes},
		"two have it, and it has proved itself":      {with(found(), func(a *Asked) { a.Contested, a.Proven = true, true }), Yes},
		"the same in SNMPv2c, which proves nothing": {
			with(byHand(), func(a *Asked) { a.Contested, a.Proven = true, true }), Contested,
		},
		"it has taken SNMPv3 before, and is silent now": {with(found(), func(a *Asked) { a.Login, a.TookV3, a.Pressed = V2C, true, true }), TookV3},
		"somebody has changed it to SNMPv2c":            {with(byHand(), func(a *Asked) { a.TookV3 = true }), Yes},
		"somebody has added it, and nobody knows yet who's there": {
			with(byHand(), func(a *Asked) { a.Unsettled = true }), Yes,
		},
		"somebody has added a router at its virtual address, or one that an eye runs on": {
			with(byHand(), func(a *Asked) { a.Virtual, a.OurOwn = true, true }), Yes,
		},
		"somebody has added it, and two have its address": {with(byHand(), func(a *Asked) { a.Contested = true }), Contested},
		"somebody has added it over v2c, and no MAC is approved yet": {
			with(byHand(), func(a *Asked) { a.Login, a.NoApprovedMAC = V2C, true }), NoApprovedMAC,
		},
		"somebody has added it over v3, and no MAC is approved": {
			with(byHand(), func(a *Asked) { a.Login, a.NoApprovedMAC = V3, true }), Yes,
		},
		"somebody has added it over v2c, and another MAC has its address": {
			with(byHand(), func(a *Asked) { a.Login, a.OtherMAC = V2C, true }), OtherMAC,
		},
		"somebody has added it over v2c, attached space, routed poller, not seen now": {
			with(byHand(), func(a *Asked) { a.Login, a.NotSeenNow = V2C, true }), NotSeen,
		},
		"somebody has added it over v3, and not seen now": {
			with(byHand(), func(a *Asked) { a.Login, a.NotSeenNow = V3, true }), Yes,
		},
		"failover pair over v2c with both contesting MACs approved": {
			with(byHand(), func(a *Asked) { a.Login, a.Contested, a.ApprovedPair = V2C, true, true }), Yes,
		},
		"somebody has added it over v3, and another MAC has its address": {
			with(byHand(), func(a *Asked) { a.Login, a.OtherMAC = V3, true }), Yes,
		},
		"outside of all management networks":   {with(found(), func(a *Asked) { a.Network = nil }), NotNamed},
		"outside, though somebody has pressed": {with(found(), func(a *Asked) { a.Network, a.Pressed = nil, true }), NotNamed},
		"another network's login":              {with(found(), func(a *Asked) { a.Network.HasLogin = false }), OtherLogin},
		"an eye that the network doesn't name": {with(found(), func(a *Asked) { a.Network.HasEye = false }), OtherEye},
		"a switch at port 10161":               {with(found(), func(a *Asked) { a.Port = 10161 }), OtherPort},
		"an eye that doesn't say which addresses it has": {
			with(found(), func(a *Asked) { a.EyeSaysWhere = false }), OldEye,
		},
		"SNMPv3 without encryption":                                     {with(found(), func(a *Asked) { a.Login, a.Pressed = V3Open, true }), Yes},
		"somebody has its network left alone":                           {with(found(), func(a *Asked) { a.LeftAlone, a.Pressed, a.Proven = true, true, true }), LeftAlone},
		"left alone, though somebody has added it":                      {with(byHand(), func(a *Asked) { a.LeftAlone = true }), Yes},
		"nothing says that it's gear":                                   {with(found(), func(a *Asked) { a.Marked = false }), NotMarked},
		"nothing says so, and somebody has pressed":                     {with(found(), func(a *Asked) { a.Marked, a.Pressed = false, true }), Yes},
		"SNMPv2c waits, whatever it is":                                 {with(found(), func(a *Asked) { a.Login, a.Marked = V2C, false }), V2CWaits},
		"SNMPv2c waits":                                                 {with(found(), func(a *Asked) { a.Login = V2C }), V2CWaits},
		"SNMPv2c after a press":                                         {with(found(), func(a *Asked) { a.Login, a.Pressed = V2C, true }), Yes},
		"it has proved itself, and an eye says that it has the address": {with(found(), func(a *Asked) { a.OurOwn, a.Proven = true, true }), Yes},
		"it has proved itself, and nobody knows who's there":            {with(found(), func(a *Asked) { a.Unsettled, a.Proven = true, true }), Yes},
		"it has proved itself, at a virtual address":                    {with(found(), func(a *Asked) { a.Virtual, a.Proven = true, true }), Virtual},
		"it has proved itself, and its neighbor is silent":              {with(found(), func(a *Asked) { a.Marked, a.Proven = false, true }), Yes},
		"a community string proves nothing to an eye with the address":  {with(found(), func(a *Asked) { a.Login, a.Pressed, a.OurOwn, a.Proven = V2C, true, true, true }), OurOwn},
		"SNMPv2c after a press, seen by nobody":                         {with(found(), func(a *Asked) { a.Login, a.Pressed, a.MACNotSeen = V2C, true, true }), MACNotSeen},
		"SNMPv3, and nobody sees its MAC":                               {with(found(), func(a *Asked) { a.MACNotSeen = true }), Yes},
	} {
		if got := May(test.asked); got != test.want {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
	}
}

// Whatever else is so: what must never happen doesn't, and more that speaks for a login never makes it refused, or more
// against it allowed.
func TestNever(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // the same each time
	is := func() bool { return r.IntN(4) > 0 }
	seen := map[Reason]bool{}
	for range 200_000 {
		a := Asked{
			Login: Version(r.IntN(3)), Port: []int{Port, Port, Port, 10161}[r.IntN(4)], ByHand: !is(), EyeLetIn: is(), EyeSaysWhere: is(), Excluded: !is(), ExcludedOther: r.IntN(8) == 0, AddressOver: !is(), OtherHardware: r.IntN(8) == 0, NoGear: r.IntN(8) == 0, LeftAlone: r.IntN(8) == 0, Deleted: r.IntN(8) == 0,
			Contested: !is(), ContestedSilent: !is(), NoApprovedMAC: !is(), OtherMAC: !is(), NotSeenNow: !is(), MACNotSeen: !is(), ApprovedPair: !is(), Unsettled: !is(), Virtual: !is(), OurOwn: !is(), Proven: !is(), TookV3: !is(), Marked: is(), Pressed: !is(),
		}
		if is() {
			a.Network = &Network{HasLogin: is(), HasEye: is()}
		}
		if !is() {
			a.Unreachable = "it can't"
		}
		a.Restored, a.OldLogin = r.IntN(16) == 0, r.IntN(16) == 0
		got := May(a)
		seen[got] = true
		named := a.Network != nil && a.Network.HasLogin && a.Network.HasEye
		for what, broken := range map[string]bool{
			"it goes to an address that's excluded, ours or virtual":                   a.Excluded || !a.ByHand && (a.Virtual || (a.OurOwn || a.Unsettled) && (!a.Proven || a.Login != V3)),
			"an eye has it that nobody has let in, or that can't get there":            !a.EyeLetIn || a.Unreachable != "",
			"it goes where it went before a backup was restored":                       a.Restored,
			"an old one goes to whoever has the address by now":                        a.OldLogin,
			"it goes where nobody has said that it may":                                !a.ByHand && !named,
			"it goes to what was only found where somebody has the network left alone": a.LeftAlone && !a.ByHand,
			"a community string goes out without anybody having said so":               a.Login == V2C && !a.ByHand && !a.Pressed,
			"a community string goes to an address that two have":                      a.Login == V2C && ((a.Contested || a.ContestedSilent) && !a.ApprovedPair || a.Unsettled && !a.ByHand),
			"a community string goes out with no approved MAC":                         a.Login == V2C && a.NoApprovedMAC,
			"a community string goes where nobody sees whom it's for":                  a.Login == V2C && !a.ByHand && a.MACNotSeen,
			"a community string goes to another MAC than the approved one":             a.Login == V2C && a.OtherMAC,
			"a community string goes out when not seen on attached space":              a.Login == V2C && a.NotSeenNow,
			"a community string goes to what has taken SNMPv3":                         a.Login == V2C && a.TookV3 && !a.ByHand,
			"a community string goes to an address after a week of silence":            a.Login == V2C && a.AddressOver,
			"a community string goes to other hardware":                                a.Login == V2C && !a.ByHand && (a.OtherHardware || a.NoGear),
			"it goes to what somebody has deleted":                                     a.Deleted && !a.ByHand,
		} {
			if got == Yes && broken {
				t.Fatalf("%s: %+v, %+v", what, a, a.Network)
			}
		}
		for i, worse := range []func(*Asked){
			func(a *Asked) { a.EyeLetIn = false }, func(a *Asked) { a.Restored = true }, func(a *Asked) { a.OldLogin = true }, func(a *Asked) { a.Unreachable = "x" }, func(a *Asked) { a.Excluded = true }, func(a *Asked) { a.ExcludedOther = true }, func(a *Asked) { a.Deleted = true }, func(a *Asked) { a.OurOwn = true },
			func(a *Asked) { a.Virtual = true }, func(a *Asked) { a.Contested = true }, func(a *Asked) { a.ContestedSilent = true }, func(a *Asked) { a.ApprovedPair = false }, func(a *Asked) { a.NoApprovedMAC = true }, func(a *Asked) { a.OtherMAC = true }, func(a *Asked) { a.NotSeenNow = true }, func(a *Asked) { a.Unsettled = true }, func(a *Asked) { a.TookV3 = true },
			func(a *Asked) { a.ByHand = false }, func(a *Asked) { a.Network = nil }, func(a *Asked) { a.EyeSaysWhere = false }, func(a *Asked) { a.Marked = false },
			func(a *Asked) { a.Pressed = false }, func(a *Asked) { a.Proven = false }, func(a *Asked) { a.AddressOver = true }, func(a *Asked) { a.OtherHardware = true }, func(a *Asked) { a.NoGear = true }, func(a *Asked) { a.LeftAlone = true },
		} {
			if got != Yes && May(with(a, worse)) == Yes {
				t.Fatalf("less speaks for it (%d), and now it may: %+v, %+v", i, a, a.Network)
			}
		}
	}
	for _, want := range append(slices.Clone(Reasons), Yes) {
		if !seen[want] && want != NoAnswer && want != AnotherNetwork { // which are decided elsewhere
			t.Errorf("no case came to %q", want)
		}
	}
}

// While a login is being changed, each of the two is decided about for itself. Nobody has answered to the new one yet, so it
// never goes out while two have the address, and it isn't held up by what only speaks against a community string.
func TestBothLoginsOfAChange(t *testing.T) {
	t.Parallel()
	v3, v2 := V3, V2C
	base := Asked{Login: V3, ByHand: true, EyeLetIn: true, Port: Port}
	for name, test := range map[string]struct {
		device Device
		want   Given
	}{
		"it isn't changed":                      {Device{Asked: base}, Given{Login: true}},
		"it's changed":                          {Device{Asked: base, Next: &v3}, Given{Login: true, Next: true}},
		"two have the address, and it's proven": {Device{Asked: with(base, func(a *Asked) { a.Contested, a.Proven = true, true }), Next: &v3}, Given{Login: true, NextWhy: Contested}},
		"two have the address, and nothing is":  {Device{Asked: with(base, func(a *Asked) { a.Contested = true }), Next: &v3}, Given{Why: Contested, NextWhy: Contested}},
		"the address is excluded":               {Device{Asked: with(base, func(a *Asked) { a.Excluded, a.Proven = true, true }), Next: &v3}, Given{Why: Excluded, NextWhy: Excluded}},
		"another MAC address has the address":   {Device{Asked: with(base, func(a *Asked) { a.Login, a.OtherMAC = V2C, true }), Next: &v3}, Given{Next: true, Why: OtherMAC}},
		"from one community string to another":  {Device{Asked: with(base, func(a *Asked) { a.Login = V2C }), Next: &v2}, Given{Login: true, Next: true}},
	} {
		got := test.device.Given()
		if got != test.want {
			t.Errorf("%s: %+v, want %+v", name, got, test.want)
		}
		// Whatever changes about either of them, the eye has to hear of it.
		d := test.device
		if d.Withheld, d.Told = got.Why, d.Only(); d.Next != nil {
			if !d.Stale() {
				t.Errorf("%s: no config has said anything about the new one, and nobody notices", name)
			}
			d.NextWithheld = &got.NextWhy
		}
		if d.Stale() {
			t.Errorf("%s: the eye knows all of it, and gets another config", name)
		}
		if d.Next != nil {
			other := OldEye
			if d.NextWithheld = &other; !d.Stale() {
				t.Errorf("%s: the new one was kept back for another reason, and nobody notices that it's over", name)
			}
		}
	}
}
