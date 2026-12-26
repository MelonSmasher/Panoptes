package api

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

func routedRange(id, eye, cidr string, every time.Duration) planRange {
	p := netip.MustParsePrefix(cidr)
	return planRange{id: id, eye: eye, space: "lan", cidr: p, anchor: p.Addr().Next(), every: every, ports: 6}
}

func attachedRange(id, eye, iface, cidr string) planRange {
	return planRange{id: id, eye: eye, space: "lan", attached: true, iface: iface, cidr: netip.MustParsePrefix(cidr), every: 30 * time.Minute}
}

func TestSweepsTakeTime(t *testing.T) {
	t.Parallel()
	near := func(what string, got, want time.Duration) {
		t.Helper()
		if got < want/10*9 || got > want/10*11 {
			t.Errorf("%s takes %s, want about %s", what, got, want)
		}
	}
	silent := routedRange("r", "east", "10.0.0.0/16", 30*time.Minute)
	near("a silent /16", silent.load(1000).takes, 17*time.Minute)
	near("one at half the rate", silent.load(500).takes, 33*time.Minute)
	limited := silent
	limited.rate = 500
	near("one that's held to half the rate", limited.load(1000).takes, 33*time.Minute)
	near("the others' share of that", limited.load(1000).shared, 16*time.Minute)
	pings := silent
	pings.ports = 0
	near("a /16 without ports", pings.load(1000).takes, 11*time.Minute)
	// No rate makes an eye open more connects at once.
	if fast := silent.load(maxRoutedRate).takes; fast < 10*time.Minute {
		t.Errorf("at the highest rate, a silent /16 takes %s", fast)
	}
	small := routedRange("r", "east", "10.0.0.0/30", time.Hour)
	near("a tiny range", small.load(1000).takes, 13*time.Second)
	near("everything there is", planRange{cidr: netip.MustParsePrefix("0.0.0.0/0"), every: time.Hour, ports: 32}.load(1).takes, 1e9*time.Second)

	near("an attached /16", attachedRange("r", "east", "eth0", "10.0.0.0/16").load(1000).takes, 11*time.Minute)
	if l := attachedRange("r", "east", "eth0", "2001:db8::/64").load(1000); l != (load{}) {
		t.Errorf("an IPv6 range takes %+v, but isn't swept", l)
	}
	never := silent
	never.every = 0
	if l := never.load(1000); l != (load{}) {
		t.Errorf("a range that's never swept takes %+v", l)
	}
}

// what a plan says about a new range, by what's in the message.
func TestRangesFitTogether(t *testing.T) {
	t.Parallel()
	const fine = ""
	day := 24 * time.Hour
	for what, tt := range map[string]struct {
		others []planRange
		add    planRange
		owned  string
		says   string
	}{
		"the first one":           {nil, routedRange("a", "east", "10.0.0.0/24", time.Hour), "", fine},
		"a neighbor":              {[]planRange{routedRange("a", "east", "10.0.0.0/24", time.Hour)}, routedRange("b", "east", "10.0.1.0/24", time.Hour), "", fine},
		"a part of another":       {[]planRange{routedRange("a", "east", "10.0.0.0/16", day)}, routedRange("b", "west", "10.0.1.0/24", time.Hour), "", "10.0.1.0/24 overlaps 10.0.0.0/16, which East collects from"},
		"all of another":          {[]planRange{routedRange("a", "east", "10.0.1.0/24", time.Hour)}, routedRange("b", "east", "10.0.0.0/16", day), "", "overlaps"},
		"the same, by one eye":    {[]planRange{routedRange("a", "east", "10.0.0.0/24", time.Hour)}, routedRange("b", "east", "10.0.0.0/24", time.Hour), "", "overlaps"},
		"the same, by another":    {[]planRange{routedRange("a", "east", "10.0.0.0/24", time.Hour)}, routedRange("b", "west", "10.0.0.0/24", time.Hour), "", fine},
		"itself, but larger":      {[]planRange{routedRange("a", "east", "10.0.0.0/24", time.Hour)}, routedRange("a", "east", "10.0.0.0/23", time.Hour), "", fine},
		"in another space":        {[]planRange{inSpace("lab", attachedRange("a", "west", "eth0", "10.0.0.0/24"))}, routedRange("b", "east", "10.0.0.0/16", day), "", fine},
		"behind and at the host":  {[]planRange{inSpace("lab", attachedRange("a", "east", "eth0", "10.0.0.0/24"))}, routedRange("b", "east", "10.0.0.0/16", day), "", "through a router"},
		"attached twice":          {[]planRange{inSpace("lab", attachedRange("a", "east", "eth0", "10.0.0.0/24"))}, attachedRange("b", "east", "eth1", "10.0.0.0/24"), "", fine},
		"one interface, 2 spaces": {[]planRange{inSpace("lab", attachedRange("a", "east", "eth0", "10.0.0.0/24"))}, attachedRange("b", "east", "eth0", "10.0.1.0/24"), "", "another address space"},
		"another eye's interface": {[]planRange{inSpace("lab", attachedRange("a", "west", "eth0", "10.0.0.0/24"))}, attachedRange("b", "east", "eth0", "10.0.1.0/24"), "", fine},
		"on the internet":         {nil, routedRange("a", "east", "203.0.113.0/24", time.Hour), "", "203.0.113.0/24 is on the internet"},
		"one's own":               {nil, routedRange("a", "east", "203.0.113.0/24", time.Hour), "203.0.113.0/24", fine},
		"more than one's own":     {nil, routedRange("a", "east", "203.0.112.0/23", time.Hour), "203.0.113.0/24", "on the internet"},
		"more than what's shared": {nil, routedRange("a", "east", "100.0.0.0/9", 30*day), "", "on the internet"},
		"shared address space":    {nil, routedRange("a", "east", "100.64.0.0/24", time.Hour), "", fine},
		"a foreign anchor":        {nil, anchoredAt("198.51.100.1", routedRange("a", "east", "10.0.0.0/24", time.Hour)), "", "the anchor 198.51.100.1 is on the internet"},
		"attached and public":     {nil, attachedRange("a", "east", "eth0", "203.0.113.0/24"), "", fine},
		"too often":               {nil, routedRange("a", "east", "10.0.0.0/16", 10*time.Minute), "", "takes about 17 minutes if nothing answers, so it can't be done every 10 minutes"},
		"just often enough":       {nil, routedRange("a", "east", "10.0.0.0/16", 20*time.Minute), "", fine},
		"too many of them":        {[]planRange{routedRange("a", "east", "10.0.0.0/16", 30*time.Minute)}, routedRange("b", "east", "10.1.0.0/16", 30*time.Minute), "", "East can't sweep all of its routed ranges"},
		"many over two eyes":      {[]planRange{routedRange("a", "west", "10.0.0.0/16", 30*time.Minute)}, routedRange("b", "east", "10.1.0.0/16", 30*time.Minute), "", fine},
		"many, but rarely":        {[]planRange{routedRange("a", "east", "10.0.0.0/16", 30*time.Minute)}, routedRange("b", "east", "10.1.0.0/16", time.Hour), "", fine},
		"attached and too large":  {nil, attachedRange("a", "east", "eth0", "10.0.0.0/14"), "", "sweep it less often"},
		"too many attached":       {[]planRange{attachedRange("a", "east", "eth0", "10.0.0.0/16"), attachedRange("b", "east", "eth0", "10.1.0.0/16")}, attachedRange("c", "east", "eth0", "10.2.0.0/16"), "", "on eth0 in time"},
		"many over 2 interfaces":  {[]planRange{attachedRange("a", "east", "eth0", "10.0.0.0/16"), attachedRange("b", "east", "eth0", "10.1.0.0/16")}, attachedRange("c", "east", "eth1", "10.2.0.0/16"), "", fine},
	} {
		p := &plan{
			eyes:   map[string]planEye{"east": {ID: "east", Name: "East", Routed: "lan", Rate: 1000}, "west": {ID: "west", Name: "West", Routed: "lan", Rate: 1000}},
			ranges: tt.others,
		}
		if tt.owned != "" {
			p.owned = []netip.Prefix{netip.MustParsePrefix(tt.owned)}
		}
		err := p.fits(tt.add)
		switch {
		case tt.says == fine && err != nil:
			t.Errorf("%s: %v", what, err)
		case tt.says != fine && (err == nil || !strings.Contains(err.Error(), tt.says)):
			t.Errorf("%s: %v, want something with %q", what, err, tt.says)
		}
	}
}

// Whatever comes out has to go together with the others, or saving it would be refused after all.
func TestAsOftenAsItCan(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		others   []planRange
		add      planRange
		from, to time.Duration
	}{
		"often enough":         {nil, routedRange("a", "east", "10.0.0.0/16", time.Hour), time.Hour, time.Hour},
		"never":                {nil, routedRange("a", "east", "10.0.0.0/16", 0), 0, 0},
		"too often":            {nil, routedRange("a", "east", "10.0.0.0/16", 10*time.Minute), 17 * time.Minute, 19 * time.Minute},
		"half of it is taken":  {[]planRange{routedRange("b", "east", "10.1.0.0/16", 34*time.Minute)}, routedRange("a", "east", "10.0.0.0/16", 10*time.Minute), 30 * time.Minute, 38 * time.Minute},
		"another eye's":        {[]planRange{routedRange("b", "west", "10.1.0.0/16", 34*time.Minute)}, routedRange("a", "east", "10.0.0.0/16", 10*time.Minute), 17 * time.Minute, 19 * time.Minute},
		"itself, as it was":    {[]planRange{routedRange("a", "east", "10.0.0.0/16", 20*time.Minute)}, routedRange("a", "east", "10.0.0.0/16", 10*time.Minute), 17 * time.Minute, 19 * time.Minute},
		"on another interface": {[]planRange{attachedRange("b", "east", "eth1", "10.8.0.0/16")}, attachedRange("a", "east", "eth0", "10.0.0.0/14"), 48 * time.Minute, 50 * time.Minute},
	} {
		p := &plan{eyes: map[string]planEye{"east": {ID: "east", Name: "East", Routed: "lan", Rate: 1000}, "west": {ID: "west", Name: "West", Routed: "lan", Rate: 1000}}, ranges: tt.others}
		got := p.asOften(tt.add)
		if got < tt.from || got > tt.to {
			t.Errorf("%s: every %s, want between %s and %s", what, got, tt.from, tt.to)
		}
		tt.add.every = got
		if err := p.fits(tt.add); err != nil {
			t.Errorf("%s: every %s doesn't fit: %v", what, got, err)
		}
	}
	// After one that wants too much, there's still room for ordinary networks, as often as they're meant to be swept.
	many := &plan{eyes: map[string]planEye{"east": {ID: "east", Name: "East", Routed: "lan", Rate: 1000}}}
	large := routedRange("large", "east", "10.0.0.0/16", 10*time.Minute)
	large.every = many.asOften(large)
	if err := many.fits(large); err != nil {
		t.Fatal(err)
	}
	for n := range 20 {
		r := routedRange(fmt.Sprint(n), "east", fmt.Sprintf("10.1.%d.0/24", n), 30*time.Minute)
		if got := many.asOften(r); got != r.every {
			t.Errorf("small one %d: every %s, want every %s", n, got, r.every)
		}
		if err := many.fits(r); err != nil {
			t.Errorf("small one %d: %v", n, err)
		}
	}
	// Nothing is left, so it's refused as it was asked for.
	full := &plan{eyes: map[string]planEye{"east": {ID: "east", Name: "East", Routed: "lan", Rate: 1000}}, ranges: []planRange{routedRange("b", "east", "10.1.0.0/16", 17*time.Minute)}}
	full.ranges[0].every = time.Duration(full.ranges[0].load(1000).shared.Seconds() * float64(time.Second))
	if got := full.asOften(routedRange("a", "east", "10.0.0.0/16", 10*time.Minute)); got != 10*time.Minute {
		t.Errorf("without any room, it's every %s", got)
	}
}

func inSpace(space string, r planRange) planRange {
	r.space = space
	return r
}

func anchoredAt(anchor string, r planRange) planRange {
	r.anchor = netip.MustParseAddr(anchor)
	return r
}

func TestCheckRange(t *testing.T) {
	t.Parallel()
	attached := func(change func(*apiv1.RangeSettings, *apiv1.RangeSettings_Attached)) *apiv1.RangeSettings {
		s := attachedDefaults()
		s.EyeId, s.Cidr = "east", "192.0.2.0/24"
		s.GetAttached().Interface = "eth0.30"
		change(s, s.GetAttached())
		return s
	}
	routed := func(change func(*apiv1.RangeSettings, *apiv1.RangeSettings_Routed)) *apiv1.RangeSettings {
		s := routedDefaults()
		s.EyeId, s.Cidr = "east", "10.0.0.0/24"
		s.GetRouted().Anchor = "10.0.0.1"
		change(s, s.GetRouted())
		return s
	}
	type a = apiv1.RangeSettings_Attached
	type r = apiv1.RangeSettings_Routed
	type s = apiv1.RangeSettings
	for what, tt := range map[string]struct {
		settings *s
		says     string // "": it's fine
	}{
		"an attached one":        {attached(func(*s, *a) {}), ""},
		"a routed one":           {routed(func(*s, *r) {}), ""},
		"an IPv6 one":            {attached(func(s *s, _ *a) { s.Cidr = "2001:db8::/64" }), ""},
		"spaces around it":       {attached(func(s *s, _ *a) { s.Cidr = " 192.0.2.0/24 " }), ""},
		"nothing at all":         {&s{}, "needs an eye"},
		"neither":                {&s{EyeId: "east", Cidr: "192.0.2.0/24"}, "either attached or routed"},
		"no eye":                 {attached(func(s *s, _ *a) { s.EyeId = "" }), "needs an eye"},
		"no network":             {attached(func(s *s, _ *a) { s.Cidr = "" }), "isn't a network"},
		"an address":             {attached(func(s *s, _ *a) { s.Cidr = "192.0.2.1" }), "isn't a network"},
		"an address in one":      {attached(func(s *s, _ *a) { s.Cidr = "192.0.2.7/24" }), ""},
		"IPv4 in IPv6":           {attached(func(s *s, _ *a) { s.Cidr = "::ffff:192.0.2.0/120" }), "isn't a network"},
		"loopback":               {attached(func(s *s, _ *a) { s.Cidr = "127.0.0.0/24" }), "loopback"},
		"everything":             {attached(func(s *s, _ *a) { s.Cidr = "0.0.0.0/0" }), "never collected"},
		"link-local":             {attached(func(s *s, _ *a) { s.Cidr = "fe80::/64" }), "link-local"},
		"no interface":           {attached(func(_ *s, a *a) { a.Interface = "" }), "network interface"},
		"a path":                 {attached(func(_ *s, a *a) { a.Interface = "../eth0" }), "network interface"},
		"a long interface":       {attached(func(_ *s, a *a) { a.Interface = "sixteencharacter" }), "network interface"},
		"an unknown protocol":    {attached(func(_ *s, a *a) { a.Listen = []string{"arp", "gopher"} }), "gopher"},
		"too rarely":             {attached(func(_ *s, a *a) { a.AskMinutes = maxMinutes + 1 }), "30 days"},
		"routed, too rarely":     {routed(func(_ *s, r *r) { r.SweepMinutes = maxMinutes + 1 }), "30 days"},
		"routed IPv6":            {routed(func(s *s, _ *r) { s.Cidr = "2001:db8::/64" }), "always IPv4"},
		"no anchor":              {routed(func(_ *s, r *r) { r.Anchor = "" }), "anchor"},
		"an IPv6 anchor":         {routed(func(_ *s, r *r) { r.Anchor = "2001:db8::1" }), "anchor"},
		"port 0":                 {routed(func(_ *s, r *r) { r.TcpPorts = []uint32{0} }), "0 isn't a TCP port"},
		"port 65536":             {routed(func(_ *s, r *r) { r.TcpPorts = []uint32{65536} }), "isn't a TCP port"},
		"a name as a DNS server": {routed(func(s *s, _ *r) { s.Resolvers = []string{"dns.example"} }), "DNS server"},
		"nobody as a DNS server": {routed(func(s *s, _ *r) { s.Resolvers = []string{"0.0.0.0"} }), "DNS server"},
		"too many packets":       {routed(func(s *s, _ *r) { s.PacketsPerSecond = maxPacketRate + 1 }), "packets"},
	} {
		_, err := checkRange(tt.settings)
		if (tt.says == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tt.says)) {
			t.Errorf("%s: %v, want something with %q", what, err, tt.says)
		}
		if err != nil && connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: the code is %v", what, connect.CodeOf(err))
		}
	}

	got, err := checkRange(attached(func(s *s, a *a) {
		s.Cidr, s.Resolvers, a.Listen = "2001:db8::/64", []string{"192.0.2.53", " 192.0.2.53", "2001:db8::53"}, []string{"mdns", "mdns"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got.every != 0 || got.refresh != 0 || got.ipv6Probe != 30*time.Minute {
		t.Errorf("an IPv6 range is swept every %s, refreshed every %s and probed every %s", got.every, got.refresh, got.ipv6Probe)
	}
	if len(got.resolvers) != 2 || len(got.listen) != 1 {
		t.Errorf("it kept repeats: %v, %v", got.resolvers, got.listen)
	}
}

func TestParseNetworkTakesOneAddress(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"192.0.2.7": "192.0.2.7/32", "2001:db8::1": "2001:db8::1/128", "192.0.2.0/24": "192.0.2.0/24", "192.0.2.7/24": "192.0.2.0/24", "2001:db8::1/64": "2001:db8::/64", "::ffff:192.0.2.7": "192.0.2.7/32",
		"fe80::1%eth0": "", "192.0.2.300": "", "": "", "example": "",
	} {
		got, err := parseNetwork(text, true)
		if want == "" {
			if err == nil {
				t.Errorf("%q is %s", text, got)
			}
			continue
		}
		if err != nil || got.String() != want {
			t.Errorf("%q is %s, %v, want %s", text, got, err, want)
		}
	}
}

func TestSpoken(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		0: "1 second", 13 * time.Second: "13 seconds", time.Minute: "1 minute", 17*time.Minute + 20*time.Second: "17 minutes", 90 * time.Minute: "90 minutes",
		5 * time.Hour: "5 hours", 72 * time.Hour: "3 days",
	} {
		if got := spoken(d); got != want {
			t.Errorf("%s is %q, want %q", d, got, want)
		}
	}
}

func TestCompareConfigs(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	a, b := []byte("a"), []byte("b")
	for what, tt := range map[string]struct {
		c    configs
		want configState
	}{
		"the newest":                {configs{applied: 3, newest: 3, appliedHash: a, newestHash: a}, configCurrent},
		"just written":              {configs{applied: 2, newest: 3, appliedHash: a, newestHash: b}, configBehind},
		"on its way":                {configs{applied: 2, newest: 3, behindSince: ago(4 * time.Minute)}, configBehind},
		"lost":                      {configs{applied: 2, newest: 3, behindSince: ago(5 * time.Minute)}, configLost},
		"never got one":             {configs{newest: 1, behindSince: ago(time.Hour)}, configLost},
		"never got one, since now":  {configs{newest: 1}, configBehind},
		"none for either":           {configs{behindSince: ago(time.Hour)}, configLost},
		"lost, and sent again":      {configs{applied: 2, newest: 3, behindSince: ago(time.Hour), reconciled: ago(time.Minute)}, configBehind},
		"lost again":                {configs{applied: 2, newest: 3, behindSince: ago(time.Hour), reconciled: ago(5 * time.Minute)}, configLost},
		"ahead":                     {configs{applied: 4, newest: 3, appliedHash: a, newestHash: a}, configForeign},
		"another one of its number": {configs{applied: 3, newest: 3, appliedHash: a, newestHash: b}, configForeign},
		"no hash":                   {configs{applied: 3, newest: 3, newestHash: b}, configForeign},
		"ahead, and seen to":        {configs{applied: 4, newest: 3, reconciled: ago(time.Minute)}, configBehind},
		"seen to in the future":     {configs{applied: 2, newest: 3, behindSince: ago(time.Hour), reconciled: ago(-time.Hour)}, configLost},
	} {
		if got := tt.c.compare(now); got != tt.want {
			t.Errorf("%s: %d, want %d", what, got, tt.want)
		}
	}
}

func TestJudgeEyes(t *testing.T) {
	t.Parallel()
	now := time.Now()
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	good := func(change ...func(*eyev1.Heartbeat)) *eyev1.Heartbeat {
		h := &eyev1.Heartbeat{
			BusNames: bus.Names,
			Version:  "1.2.3", StartedAt: timestamppb.New(now), Activity: eyev1.Activity_ACTIVITY_COLLECTING, AppliedConfig: &enrollv1.AppliedEyeConfig{Version: 1},
			Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK}, Outbox: &eyev1.OutboxStatus{},
			Collectors: []*eyev1.CollectorStatus{
				{Collector: &eyev1.CollectorStatus_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, State: eyev1.CollectorState_COLLECTOR_STATE_OK},
				{Collector: &eyev1.CollectorStatus_Method{Method: envelopev1.Method_METHOD_IP_SWEEP}, State: eyev1.CollectorState_COLLECTOR_STATE_DISABLED},
				{Collector: &eyev1.CollectorStatus_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS}, State: eyev1.CollectorState_COLLECTOR_STATE_WARNING, Message: "quiet here"},
			},
		}
		for _, c := range change {
			c(h)
		}
		return h
	}
	failing := func(h *eyev1.Heartbeat) {
		h.Collectors[0].State, h.Collectors[0].Message = eyev1.CollectorState_COLLECTOR_STATE_ERROR, "interface vlan30 missing"
	}
	unguarded := func(h *eyev1.Heartbeat) {
		h.Guard = &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_STALE, Problem: "the last check was an hour ago"}
	}
	for what, tt := range map[string]struct {
		row   eyeRow
		want  apiv1.EyeState
		first string // what the first problem has in it
		count int
	}{
		"fine":            {eyeRow{enrolled: ago(time.Hour), heard: ago(time.Minute), clock: ago(time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_ONLINE, "", 0},
		"new":             {eyeRow{enrolled: ago(time.Hour)}, apiv1.EyeState_EYE_STATE_WAITING, "", 0},
		"enrolled again":  {eyeRow{enrolled: ago(time.Second), heard: ago(time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_WAITING, "", 0},
		"silent":          {eyeRow{enrolled: ago(time.Hour), heard: ago(5 * time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_OFFLINE, "5 minutes", 1},
		"from the future": {eyeRow{enrolled: ago(time.Hour), heard: ago(-time.Hour), reported: good()}, apiv1.EyeState_EYE_STATE_OFFLINE, "clock was wrong", 1},
		"enrolled later":  {eyeRow{enrolled: ago(-time.Hour), heard: ago(time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_ONLINE, "", 0},
		"copied":          {eyeRow{enrolled: ago(time.Hour), heard: ago(0), twice: ago(9 * time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_DEGRADED, "Two machines use", 1},
		"was copied":      {eyeRow{enrolled: ago(time.Hour), heard: ago(0), twice: ago(11 * time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_ONLINE, "", 0},
		"shut out":        {eyeRow{enrolled: ago(time.Hour), revoked: ago(time.Second), heard: ago(time.Second), reported: good(failing)}, apiv1.EyeState_EYE_STATE_REVOKED, "", 0},
		"a failing sweep": {eyeRow{enrolled: ago(time.Hour), heard: ago(0), reported: good(failing)}, apiv1.EyeState_EYE_STATE_DEGRADED, "arp_sweep fails: interface vlan30 missing", 1},
		"without a guard": {eyeRow{enrolled: ago(time.Hour), heard: ago(0), reported: good(failing, unguarded)}, apiv1.EyeState_EYE_STATE_DEGRADED, "an hour ago", 1},
		"a fast clock":    {eyeRow{enrolled: ago(time.Hour), heard: ago(time.Minute), clock: ago(-4 * time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_DEGRADED, "5 minutes ahead", 1},
		"a slow clock":    {eyeRow{enrolled: ago(time.Hour), heard: ago(0), clock: ago(5 * time.Hour), reported: good()}, apiv1.EyeState_EYE_STATE_DEGRADED, "5 hours behind", 1},
		"an old config":   {eyeRow{enrolled: ago(time.Hour), heard: ago(0), behindSince: ago(10 * time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_DEGRADED, "newest config", 1},
		"a new config":    {eyeRow{enrolled: ago(time.Hour), heard: ago(0), behindSince: ago(time.Minute), reported: good()}, apiv1.EyeState_EYE_STATE_ONLINE, "", 0},
		"a full disk":     {eyeRow{enrolled: ago(time.Hour), heard: ago(0), reported: good(func(h *eyev1.Heartbeat) { h.Outbox.Problem = "no space" })}, apiv1.EyeState_EYE_STATE_DEGRADED, "no space", 1},
	} {
		tt.row.eye = &apiv1.Eye{}
		tt.row.judge(now)
		e := tt.row.eye
		if e.GetState() != tt.want || len(e.GetProblems()) != tt.count || (tt.count > 0 && !strings.Contains(e.GetProblems()[0], tt.first)) {
			t.Errorf("%s: %v with %q, want %v with %d problems, and %q in the first", what, e.GetState(), e.GetProblems(), tt.want, tt.count, tt.first)
		}
	}
}

// Every type that the log offers as a filter has to be one that events can have.
func TestEventTypesExist(t *testing.T) {
	t.Parallel()
	known := map[string]bool{}
	details := (&eventsv1.Event{}).ProtoReflect().Descriptor().Oneofs().ByName("detail").Fields()
	for i := range details.Len() {
		known[strings.Replace(string(details.Get(i).Name()), "_", ".", 1)] = true
	}
	for _, typ := range eventTypes {
		if !known[typ] {
			t.Errorf("there's no event %q", typ)
		}
	}
}
