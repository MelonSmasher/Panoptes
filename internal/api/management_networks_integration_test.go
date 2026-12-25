//go:build integration

package api

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// needsConfirmation reports whether a call was refused because nobody has confirmed lately who they are.
func needsConfirmation(err error) bool {
	return connect.CodeOf(err) == connect.CodeFailedPrecondition && strings.Contains(err.Error(), openingManagement) && strings.Contains(err.Error(), "your password again")
}

// A management network says where logins may go by themselves. Whatever adds to that takes the password, and what only
// takes away from it doesn't. It's never larger than what somebody has said.
func TestIntegrationManagementNetworks(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	east, west := f.enrolled("acme", "east"), f.enrolled("acme", "west")
	b := f.as("acme-admin")
	s := b.infrastructure()
	login := func(name string, a *apiv1.SnmpAccess) string {
		return call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: name, Access: a}).GetLogin().GetLoginId()
	}
	gear, old := login("Gear", v3("gear")), login("Old gear", v2c("a community", nil))
	open := v3("open")
	open.GetUser().PrivProtocol, open.GetUser().PrivPassphrase = "none", ""
	unencrypted := login("Without encryption", open)
	configs := func() (n int) {
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_configs`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := configs()

	set := &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", LoginIds: []string{old, gear}, EyeIds: []string{"west", "east"}}
	with := func(change func(*apiv1.ManagementNetworkSettings)) *apiv1.ManagementNetworkSettings {
		c := proto.CloneOf(set)
		change(c)
		return c
	}
	for what, c := range map[string]struct {
		set  *apiv1.ManagementNetworkSettings
		says string
	}{
		"no network":                {with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "the basement" }), "isn't a network"},
		"an address in one":         {with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.0.7/24" }), "do you mean 10.0.0.0/24"},
		"IPv6":                      {with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "fd00::/64" }), "IPv4"},
		"too large":                 {with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.0.0/15" }), "too large"},
		"on the internet":           {with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "198.51.100.0/24" }), ""},
		"no login":                  {with(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = nil }), "choose the login"},
		"a login twice":             {with(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = []string{gear, gear} }), "twice"},
		"six logins":                {with(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = []string{"1", "2", "3", "4", "5", "6"} }), "5 logins"},
		"SNMPv3 without encryption": {with(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = []string{unencrypted} }), "no encryption"},
		"no eye":                    {with(func(c *apiv1.ManagementNetworkSettings) { c.EyeIds = nil }), "choose the eye"},
		"an eye twice":              {with(func(c *apiv1.ManagementNetworkSettings) { c.EyeIds = []string{"east", "east"} }), "twice"},
		"an address space where the eyes can't get": {with(func(c *apiv1.ManagementNetworkSettings) { c.AddressSpaceId = "lab" }), "can't reach"},
	} {
		refused(t, what, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: c.set}, connect.CodeInvalidArgument, c.says)
	}
	refused(t, "a login that isn't there", s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: with(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = []string{"nope"} })}, connect.CodeNotFound, "login")
	refused(t, "an eye that isn't there", s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: with(func(c *apiv1.ManagementNetworkSettings) { c.EyeIds = []string{"north"} })}, connect.CodeNotFound, "eye")

	made := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: set}).GetNetwork()
	id := made.GetManagementNetworkId()
	want := with(func(c *apiv1.ManagementNetworkSettings) {
		c.AddressSpaceId, c.SiteId, c.EyeIds = "lan", "hq", []string{"east", "west"}
	})
	if diff := cmp.Diff(want, made.GetSettings(), protocmp.Transform()); diff != "" {
		t.Errorf("it isn't as it was asked for (-want +got):\n%s", diff)
	}
	if made.GetLogins()[0].GetName() != "Old gear" || made.GetLogins()[1].GetName() != "Gear" || made.GetEyes()[0].GetName() != "acme East" || made.GetAddressSpace().GetName() != "acme LAN" {
		t.Errorf("the names are %v", made)
	}
	refused(t, "one that overlaps", s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.0.128/25" })}, connect.CodeAlreadyExists, "10.0.0.0/24")
	refused(t, "deleting a login that it takes", s.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: gear}, connect.CodeFailedPrecondition, "10.0.0.0/24")
	if list := call(t, f.as("other-admin").infrastructure().ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks(); len(list) != 0 {
		t.Errorf("another organization sees %v", list)
	}
	// Its eyes ask there who answers. That's all: no login goes anywhere.
	asksIn := func(e *keyedEye) (all []string) {
		c := e.config()
		if len(c.GetInfrastructureDevices()) != 0 {
			t.Errorf("an eye is told to read %v", c.GetInfrastructureDevices())
		}
		for _, d := range c.GetEngineDiscoveries() {
			ip, _ := netip.AddrFromSlice(d.GetPrefix().GetNetworkIp())
			all = append(all, netip.PrefixFrom(ip, int(d.GetPrefix().GetLength())).String())
		}
		return all
	}
	asking := func(what string, inEast, inWest []string) {
		t.Helper()
		if e, w := asksIn(east), asksIn(west); !slices.Equal(e, inEast) || !slices.Equal(w, inWest) {
			t.Errorf("%s: the eyes ask in %v and %v, want %v and %v", what, e, w, inEast, inWest)
		}
	}
	asking("once it's named", []string{"10.0.0.0/24"}, []string{"10.0.0.0/24"})
	if configs() == before {
		t.Error("no config has been written")
	}

	// From here on, nobody has confirmed anything lately.
	f.clock.advance(24 * time.Hour)
	x := func(cidr, space string) string {
		return call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: cidr, AddressSpaceId: space}).GetExclusion().GetExclusionId()
	}
	excludedFor := func(e *keyedEye) int { return len(e.config().GetExclusions()) }
	had := excludedFor(west)
	inside := x("10.0.0.64/28", "lan")
	// The west has nothing else there, and must know right away what it isn't to ask.
	if n := excludedFor(west) - had; n != 1 {
		t.Errorf("an eye that only asks there was told of %d new exclusions, want 1", n)
	}
	outside, everywhere, elsewhere := x("10.0.9.0/24", "lan"), x("10.0.0.7/32", ""), x("10.0.0.0/24", "lab")
	update := func(change func(*apiv1.ManagementNetworkSettings)) func() error {
		return func() error {
			c := proto.CloneOf(want)
			change(c)
			_, err := s.UpdateManagementNetwork(t.Context(), connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: c}))
			return err
		}
	}
	exclude := func(id, cidr, space string) func() error {
		return func() error {
			_, err := b.settings().UpdateExclusion(t.Context(), connect.NewRequest(&apiv1.UpdateExclusionRequest{ExclusionId: id, Cidr: cidr, AddressSpaceId: space}))
			return err
		}
	}
	include := func(id string) func() error {
		return func() error {
			_, err := b.settings().DeleteExclusion(t.Context(), connect.NewRequest(&apiv1.DeleteExclusionRequest{ExclusionId: id}))
			return err
		}
	}
	for what, do := range map[string]func() error{
		"another one": func() error {
			_, err := s.CreateManagementNetwork(t.Context(), connect.NewRequest(&apiv1.CreateManagementNetworkRequest{Settings: with(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.5.0/24" })}))
			return err
		},
		"a larger one":                      update(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.0.0/23" }),
		"another network of the same size":  update(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.3.0/24" }),
		"the logins in another order":       update(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds = []string{gear, old} }),
		"an exclusion in it that's gone":    include(inside),
		"an exclusion in it that's smaller": exclude(inside, "10.0.0.64/29", "lan"),
		"one that's somewhere else now":     exclude(inside, "10.0.9.0/28", "lan"),
		"one for all address spaces, gone":  include(everywhere),
		"one for all, now only for the lab": exclude(everywhere, "10.0.0.7/32", "lab"),
	} {
		if err := do(); !needsConfirmation(err) {
			t.Errorf("%s doesn't take the password: %v", what, err)
		}
	}
	for _, step := range []struct {
		what string
		do   func() error
		asks [][]string // where the two eyes ask then, if that's looked at
	}{
		{"the same again", update(func(*apiv1.ManagementNetworkSettings) {}), nil},
		{"a smaller one", update(func(c *apiv1.ManagementNetworkSettings) { c.Cidr = "10.0.0.0/25" }), [][]string{{"10.0.0.0/25"}, {"10.0.0.0/25"}}},
		{"one login and one eye less", update(func(c *apiv1.ManagementNetworkSettings) {
			c.Cidr, c.LoginIds, c.EyeIds = "10.0.0.0/25", []string{gear}, []string{"east"}
		}), [][]string{{"10.0.0.0/25"}, nil}},
		{"an exclusion elsewhere that's gone", include(outside), nil},
		{"an exclusion in another address space that's gone", include(elsewhere), nil},
		{"an exclusion that's larger", exclude(inside, "10.0.0.64/26", "lan"), nil},
		{"an exclusion that holds everywhere now", exclude(inside, "10.0.0.64/26", ""), nil},
	} {
		if err := step.do(); err != nil {
			t.Errorf("%s: %v", step.what, err)
		}
		if step.asks != nil {
			asking(step.what, step.asks[0], step.asks[1])
		}
	}
	// What was taken away doesn't come back without the password either.
	for what, do := range map[string]func() error{
		"the other login":      update(func(c *apiv1.ManagementNetworkSettings) { c.Cidr, c.EyeIds = "10.0.0.0/25", []string{"east"} }),
		"the other eye":        update(func(c *apiv1.ManagementNetworkSettings) { c.Cidr, c.LoginIds = "10.0.0.0/25", []string{gear} }),
		"the size that it had": update(func(c *apiv1.ManagementNetworkSettings) { c.LoginIds, c.EyeIds = []string{gear}, []string{"east"} }),
	} {
		if err := do(); !needsConfirmation(err) {
			t.Errorf("%s comes back without the password: %v", what, err)
		}
	}
	call(t, s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: id})
	asking("once it's gone", nil, nil)
	refused(t, "deleting it twice", s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: id}, connect.CodeNotFound, "")
	call(t, s.DeleteSnmpLogin, &apiv1.DeleteSnmpLoginRequest{LoginId: gear})
	if err := include(inside)(); err != nil {
		t.Errorf("without a management network, an exclusion still takes the password: %v", err)
	}
	// But one over a device that's read does, because its login goes out again then. If nobody reads it, nothing does.
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("east", "Core", "10.0.0.200"), Access: v3("own")})
	call(t, s.CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{Settings: readBy("", "Spare", "10.0.0.201"), Access: v3("own")})
	if err := include(x("10.0.0.200/32", "lan"))(); !needsConfirmation(err) {
		t.Errorf("a device that's read isn't excluded any more, without the password: %v", err)
	}
	if err := include(x("10.0.0.201/32", ""))(); err != nil {
		t.Errorf("a device that nobody reads: %v", err)
	}
}

// Whoever is meant by a management network stays who's meant. Each eye has to reach all of it in its address space, when
// it's named and after everything else that somebody changes.
func TestIntegrationAManagementNetworkMeansTheSameHosts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s, set := b.infrastructure(), b.settings()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	name := func(cidr string) *apiv1.CreateManagementNetworkRequest {
		return &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{Cidr: cidr, AddressSpaceId: "lan", LoginIds: []string{login}, EyeIds: []string{"east"}}}
	}
	drop := func(id string) {
		t.Helper()
		call(t, s.DeleteManagementNetwork, &apiv1.DeleteManagementNetworkRequest{ManagementNetworkId: id})
	}

	// Its host is in a part of it, in another address space: those are other hosts, and one of them is excluded there.
	f.ranged("acme", "inside", "lab", "10.0.5.0/24", "eth1")
	refused(t, "around a network of another address space", s.CreateManagementNetwork, name("10.0.0.0/16"), connect.CodeInvalidArgument, "10.0.5.0/24 in another address space")
	refused(t, "in one", s.CreateManagementNetwork, name("10.0.5.128/25"), connect.CodeInvalidArgument, "10.0.5.0/24 in another address space")
	f.exec(`DELETE FROM ranges`)
	f.ranged("acme", "inside", "lan", "10.0.5.0/24", "eth1")
	drop(call(t, s.CreateManagementNetwork, name("10.0.0.0/16")).GetNetwork().GetManagementNetworkId())
	refused(t, "partly on the internet", s.CreateManagementNetwork, name("172.31.0.0/15"), connect.CodeInvalidArgument, "")
	refused(t, "around an owned network", s.CreateManagementNetwork, name("203.0.112.0/23"), connect.CodeInvalidArgument, "on the internet")
	call(t, set.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "203.0.113.0/24"})
	refused(t, "around an owned network, once it's owned", s.CreateManagementNetwork, name("203.0.112.0/23"), connect.CodeInvalidArgument, "on the internet")

	owned := call(t, s.CreateManagementNetwork, name("203.0.113.0/25")).GetNetwork().GetManagementNetworkId()
	refused(t, "an owned network that isn't any more", set.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"}, connect.CodeFailedPrecondition, "gear is managed in 203.0.113.0/25")
	drop(owned)
	call(t, set.RemoveOwnedNetwork, &apiv1.RemoveOwnedNetworkRequest{Cidr: "203.0.113.0/24"})

	call(t, s.CreateManagementNetwork, name("10.7.0.0/16"))
	in := func(space string) *apiv1.CreateRangeRequest {
		return &apiv1.CreateRangeRequest{Settings: &apiv1.RangeSettings{EyeId: "east", SiteId: "hq", AddressSpaceId: space, Cidr: "10.7.3.0/24", Reach: &apiv1.RangeSettings_Attached_{Attached: &apiv1.RangeSettings_Attached{Interface: "eth7"}}}}
	}
	refused(t, "a range of another address space inside", set.CreateRange, in("lab"), connect.CodeFailedPrecondition, "gear is managed in 10.7.0.0/16")
	call(t, set.CreateRange, in("lan"))
	refused(t, "an eye whose routes are in another address space", b.eyes().UpdateEye, &apiv1.UpdateEyeRequest{EyeId: "east", Name: "East", SiteId: "hq", RoutedAddressSpaceId: "lab"}, connect.CodeFailedPrecondition, "gear is managed in 10.7.0.0/16")
}

// Whoever has named a network before eyes asked there was told that nothing is sent. So it's silent until somebody says
// otherwise, whatever else changes about it.
func TestIntegrationANetworkFromBeforeStaysSilent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	east := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	s := b.infrastructure()
	login := call(t, s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Gear", Access: v3("gear")}).GetLogin().GetLoginId()
	set := &apiv1.ManagementNetworkSettings{Cidr: "10.0.0.0/24", AddressSpaceId: "lan", LoginIds: []string{login}, EyeIds: []string{"east"}}
	made := call(t, s.CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: set}).GetNetwork()
	id := made.GetManagementNetworkId()
	asks := func() int { return len(east.config().GetEngineDiscoveries()) }
	if !made.GetAsks() || asks() != 1 {
		t.Errorf("a new one is %v, and the eye asks in %d", made, asks())
	}
	start := &apiv1.StartAskingManagementNetworkRequest{ManagementNetworkId: id}
	refused(t, "one that asks already", s.StartAskingManagementNetwork, start, connect.CodeFailedPrecondition, "asked already")
	f.exec(`UPDATE management_networks SET asks = false`) // that's what the migration gives those that are there
	set.Cidr = "10.0.0.0/25"
	if is := call(t, s.UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: id, Settings: set}).GetNetwork(); is.GetAsks() || asks() != 0 {
		t.Errorf("a change has it asked: %v", is)
	}
	if list := call(t, s.ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks(); list[0].GetAsks() {
		t.Error("the list says that it's asked")
	}
	refused(t, "somebody else's", f.as("other-admin").infrastructure().StartAskingManagementNetwork, start, connect.CodeNotFound, "")
	if is := call(t, s.StartAskingManagementNetwork, start).GetNetwork(); !is.GetAsks() || asks() != 1 {
		t.Errorf("once somebody has said so, it's %v, and the eye asks in %d", is, asks())
	}
}
