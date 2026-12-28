package api

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/looksfree"
)

// What's known of an address without a sign is only worked out once for all those that have the same in common. So nothing may be missing from
// what they have in common: networks, parts that an eye went through or left out by themselves, and what servers and people say of DHCP.
func TestAddressesWithTheSameInCommon(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	today := looksfree.DayOf(now)
	pick := func(rnd *rand.Rand, from ...string) netip.Prefix {
		return netip.MustParsePrefix(from[rnd.IntN(len(from))])
	}
	free, given, asked := 0, 0, 0
	for seed := range uint64(150) {
		rnd := rand.New(rand.NewPCG(seed, 3)) //nolint:gosec // a test
		whole := netip.MustParsePrefix("10.1.0.0/23")
		part := func() netip.Prefix {
			return pick(rnd, "10.1.0.0/24", "10.1.1.0/24", "10.1.0.128/25", "10.1.1.64/26", "10.1.0.0/23", "10.1.0.4/30", "10.1.1.8/31", "10.1.0.77/32")
		}
		router := looksfree.Router{Read: map[looksfree.Day]uint32{}, Told: map[looksfree.Day]uint32{}, Starts: []time.Time{now.AddDate(0, 0, -200)}}
		eye := looksfree.Eye{Attached: true, Ranges: []netip.Prefix{whole}, Listed: 40}
		if rnd.IntN(3) == 0 {
			eye.Ranges = []netip.Prefix{part(), part()}
		}
		var looks []goneThrough
		nets := []netip.Prefix{whole}
		if rnd.IntN(2) == 0 {
			nets = []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24"), netip.MustParsePrefix("10.1.1.0/24")}
		}
		for n := range looksfree.Day(70) {
			router.Read[today-n], router.Told[today-n] = 1<<24-1, 1<<24-1
			for i, net := range nets {
				var skipped []netip.Prefix
				if i == 0 && n < 9 && rnd.IntN(12) == 0 {
					skipped = []netip.Prefix{part()}
				}
				place := "hq"
				if rnd.IntN(4) == 0 && n > 45 {
					place = "branch"
				}
				eye.Sweeps = append(eye.Sweeps, looksfree.Swept{On: today - n, Net: net, Hours: 1<<24 - 1, Skipped: skipped, Places: []string{place}, Sample: []int32{1, 2, 3, 4}, Others: 3})
				looks = append(looks, goneThrough{on: day(today - n), net: net, skipped: skipped})
			}
		}
		eye.Routers = []looksfree.Router{router}
		var scopes []looksfree.Scope
		for i := range rnd.IntN(4) {
			net := part()
			said := now.Add(-time.Duration(rnd.IntN(80)) * time.Minute)
			scopes = append(scopes, looksfree.Scope{Server: string(rune('a' + i)), Name: string(rune('a' + i)), Net: net, Said: said, Off: rnd.IntN(5) == 0,
				All: looksfree.Span{First: net.Addr(), Last: after(net.Addr(), addressesIn(net)/2)}, Kept: []netip.Addr{after(net.Addr(), addressesIn(net)-1)}})
		}
		networks := []netip.Prefix{whole}
		if rnd.IntN(2) == 0 {
			networks = []netip.Prefix{part(), part()}
		}
		r := listedRange{net: whole, now: now, window: 30, looks: looks, signs: map[netip.Addr]*signsOf{netip.MustParseAddr("10.1.0.99"): {listed: day(today - 3)}},
			free: &looksfree.Range{Now: now, Networks: networks, Eyes: []looksfree.Eye{eye}, Lists: looksfree.Lists(scopes, nil, now)}}
		if rnd.IntN(2) == 0 {
			r.dhcpPart = &apiv1.DhcpPart{}
			r.free.DHCP = &looksfree.DHCP{Said: looksfree.Said{At: now.AddDate(0, 0, -40-rnd.IntN(20))}}
		}
		r.findSpecial()
		for _, p := range eye.Ranges {
			if p.Bits() > whole.Bits() {
				r.special = append(r.special, p)
			}
		}
		apart := r
		for n := range addressesIn(whole) {
			ip := after(whole.Addr(), n)
			alone := apart // without anything that's remembered
			got, want := r.at(ip), alone.at(ip)
			if !proto.Equal(got, want) {
				t.Fatalf("seed %d, %s: %v, and by itself %v", seed, ip, got, want)
			}
			asked++
			if got.GetLooksFree() {
				free++
			}
			if got.GetState() == apiv1.AddressStretch_STATE_DHCP {
				given++
			}
		}
	}
	if free < asked/50 || given < asked/50 {
		t.Errorf("of %d addresses, %d look free and %d are given out, so this shows little", asked, free, given)
	}
}

// One list can cover only part of a /24. Reuse its slice for matches,
// without treating addresses outside the list as part of it.
func TestListsAtOneNetwork(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix
	r := listedRange{free: &looksfree.Range{Lists: []looksfree.List{
		{Net: p("192.0.2.0/25")},
		{Net: p("192.0.4.0/23")},
		{Net: p("192.0.5.128/25")},
	}}}
	at := func(ip string) []*looksfree.List { return r.listsAt(netip.MustParseAddr(ip)) }
	if got := at("192.0.2.128"); len(got) != 0 {
		t.Fatalf("outside the only list: %v", got)
	}
	first, last := at("192.0.2.0"), at("192.0.2.127")
	if len(first) != 1 || len(last) != 1 || first[0] != &r.free.Lists[0] || &first[0] != &last[0] {
		t.Fatal("addresses of the same list did not reuse it")
	}
	if len(at("192.0.3.1")) != 0 || len(at("192.0.4.1")) != 1 || len(at("192.0.5.1")) != 1 || len(at("192.0.5.128")) != 2 {
		t.Fatal("wrong lists after crossing a block boundary")
	}
}
