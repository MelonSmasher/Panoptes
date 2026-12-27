package looksfree

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	now     = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	today   = DayOf(now)
	network = netip.MustParsePrefix("192.0.2.0/24")
	it      = netip.MustParseAddr("192.0.2.77")
)

const allDay = 1<<24 - 1

func ago(days int) time.Time { return now.AddDate(0, 0, -days) }

// good is an attached range with a router that's read and tells everything, where an address looks free. edit changes it.
func good(edit func(*Range)) *Range {
	e := Eye{
		Attached: true, Ranges: []netip.Prefix{network}, Listed: 40,
		Routers:  []Router{router()},
		Coverage: map[netip.Prefix]map[Day]Coverage{network: {}},
	}
	for n := range Day(40) {
		e.Sweeps = append(e.Sweeps, Swept{On: today - n, Net: network, Hours: allDay, Places: []string{"hq/eth0"}, Gateways: []string{"00:00:5e:00:53:01"}, Sample: []int32{1, 2, 3, 4}, Others: 3})
		e.Coverage[network][today-n] = Coverage{Answered: 10, Known: 10}
	}
	// Pre-declaration sweep establishing continuity across the default ago(60) DHCP declaration.
	e.Sweeps = append(e.Sweeps, Swept{On: today - 61, Net: network, Hours: allDay, Places: []string{"hq/eth0"}, Gateways: []string{"00:00:5e:00:53:01"}, Sample: []int32{1, 2, 3, 4}, Others: 3})
	r := &Range{Now: now, Networks: []netip.Prefix{network}, Eyes: []Eye{e}, DHCP: &DHCP{Said: Said{ago(60)}}}
	if edit != nil {
		edit(r)
	}
	return r
}

func router() Router {
	x := Router{Read: map[Day]uint32{}, Told: map[Day]uint32{}, Starts: []time.Time{ago(200)}}
	for n := range Day(42) {
		x.Read[today-n], x.Told[today-n] = allDay, allDay
	}
	return x
}

// routed is the same behind a router.
func routed(edit func(*Range)) *Range {
	return good(func(r *Range) {
		e := &r.Eyes[0]
		e.Attached = false
		for i := range e.Sweeps {
			e.Sweeps[i].Places, e.Sweeps[i].Sample = []string{"hq/"}, nil
		}
		if edit != nil {
			edit(r)
		}
	})
}

// days changes some days, which are so long ago.
func days(from, to int, edit func(*Swept)) func(*Range) {
	return func(r *Range) {
		for i := range r.Eyes[0].Sweeps {
			if s := &r.Eyes[0].Sweeps[i]; s.On <= today-Day(from) && s.On >= today-Day(to) {
				edit(s)
			}
		}
	}
}

func without(from, to int) func(*Range) {
	return func(r *Range) {
		r.Eyes[0].Sweeps = slices.DeleteFunc(r.Eyes[0].Sweeps, func(s Swept) bool { return s.On <= today-Day(from) && s.On >= today-Day(to) })
	}
}

func noRouter(edit func(*Range)) *Range {
	return good(func(r *Range) {
		r.Eyes[0].Routers, r.Eyes[0].Unread, r.Reach = nil, true, &Said{ago(20)}
		if edit != nil {
			edit(r)
		}
	})
}

func hours(list ...int) (h uint32) {
	for _, n := range list {
		h |= 1 << n
	}
	return h
}

// kmvSample builds a sorted bottom-SampleSize hash slice from a seed for n hosts (plus optional extra hosts).
func kmvSample(base []int32, extra []int32) []int32 {
	out := slices.Concat(base, extra)
	slices.Sort(out)
	out = slices.Compact(out)
	return out[:min(len(out), SampleSize)]
}

func fakeHashes(seed uint64, n int) []int32 {
	rnd := rand.New(rand.NewPCG(seed, 99)) //nolint:gosec // a test
	out := make([]int32, n)
	for i := range out {
		out[i] = int32(rnd.Uint32() >> 1) //nolint:gosec // 31 bits
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// The cases are those of the design, and those that were found later.
func TestWhenAnAddressLooksFree(t *testing.T) {
	t.Parallel()
	static20 := fakeHashes(1, 20)
	laptops80 := fakeHashes(2, 80)
	otherNet100 := fakeHashes(3, 100)
	for what, c := range map[string]struct {
		r    *Range
		ip   netip.Addr
		sign int // how many days ago, or 0 for never
		want string
	}{
		"everything is as it should be": {r: good(nil), want: "free, 30 days"},
		"the same behind a router":      {r: routed(nil), want: "free, 30 days"},

		// Days.
		"Panoptes has run for 3 days": {r: good(func(r *Range) {
			without(3, 99)(r)
			r.DHCP.At = ago(1)
		}), want: "too_few_days, 3 days"},
		"nobody has looked today yet":           {r: good(without(0, 0)), want: "free, 30 days"},
		"nobody has looked since yesterday":     {r: good(without(0, 1)), want: "not_looked_at, 30 days"},
		"off for 3 days":                        {r: good(without(5, 7)), want: "free, 30 days"},
		"off for a week, back for 5 days":       {r: good(without(5, 11)), want: "too_few_days, 5 days"},
		"off for a week, back for 7 days":       {r: good(without(7, 13)), want: "free, 30 days"},
		"swept only at night":                   {r: good(days(0, 99, func(s *Swept) { s.Hours = hours(0, 1, 2, 3, 4, 5) })), want: "too_few_days, 0 days"},
		"swept in two quarters":                 {r: good(days(0, 99, func(s *Swept) { s.Hours = hours(5, 6) })), want: "too_few_days, 0 days"},
		"swept in three quarters":               {r: good(days(0, 99, func(s *Swept) { s.Hours = hours(1, 9, 20) })), want: "free, 30 days"},
		"something answered for others all day": {r: good(days(3, 20, func(s *Swept) { s.Hours = 0 })), want: "too_few_days, 3 days"},
		"nobody answered for a day":             {r: good(days(3, 3, func(s *Swept) { s.Sample, s.Others = nil, 0 })), want: "free, 30 days"},

		"swept badly since two days ago":  {r: good(days(0, 1, func(s *Swept) { s.Hours = hours(5) })), want: "too_few_days, 29 days"},
		"swept badly since five days ago": {r: good(days(0, 4, func(s *Swept) { s.Hours = hours(5) })), want: "too_few_days, 23 days"},

		// The address.
		"there was a sign a week ago":            {r: good(nil), sign: 7, want: "sign, 30 days"},
		"there was one on the first of the days": {r: good(nil), sign: 29, want: "sign, 30 days"},
		"there was one before that":              {r: good(nil), sign: 30, want: "free, 30 days"},
		"it's excluded":                          {r: good(days(0, 99, func(s *Swept) { s.Skipped = []netip.Prefix{netip.MustParsePrefix("192.0.2.77/32")} })), want: "left_out too_few_days, 0 days"},
		"it was excluded until yesterday":        {r: good(days(2, 99, func(s *Swept) { s.Skipped = []netip.Prefix{netip.MustParsePrefix("192.0.2.77/32")} })), want: "too_few_days, 2 days"},
		"another one is excluded":                {r: good(days(0, 99, func(s *Swept) { s.Skipped = []netip.Prefix{netip.MustParsePrefix("192.0.2.78/32")} })), want: "free, 30 days"},
		"the network's own address":              {r: good(nil), ip: netip.MustParseAddr("192.0.2.0"), want: "no_network, 30 days"},
		"the broadcast address":                  {r: good(nil), ip: netip.MustParseAddr("192.0.2.255"), want: "no_network, 30 days"},
		"overlapping /23 and /24 broadcast edge": {r: good(func(r *Range) {
			r.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/23"), network}
			r.Eyes[0].Ranges = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/23")}
			for i := range r.Eyes[0].Sweeps {
				r.Eyes[0].Sweeps[i].Net = netip.MustParsePrefix("192.0.2.0/23")
			}
		}), ip: netip.MustParseAddr("192.0.2.255"), want: "no_network, 30 days"},
		"a /31 router link address": {r: good(func(r *Range) {
			r.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.76/31")}
		}), ip: netip.MustParseAddr("192.0.2.77"), want: "no_network, 30 days"},
		"a /32 loopback address": {r: good(func(r *Range) {
			r.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.77/32")}
		}), ip: netip.MustParseAddr("192.0.2.77"), want: "no_network, 30 days"},
		"the range is larger than the network": {r: good(func(r *Range) { r.Networks = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/26")} }), want: "no_network, 30 days"},
		"the range was made larger last week": {r: good(func(r *Range) {
			for i := range r.Eyes[0].Sweeps {
				if i >= 7 {
					r.Eyes[0].Sweeps[i].Net = netip.MustParsePrefix("192.0.2.0/26")
				}
			}
		}), want: "too_few_days dhcp_outdated, 7 days"},

		// Another network.
		// What DHCP gives out (and all_reachable) has to be said again even after 30 days on the new network.
		"the eye was moved to another site": {r: good(days(10, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })), want: "too_few_days dhcp_outdated, 10 days"},
		"other devices answer since then":   {r: good(days(10, 99, func(s *Swept) { s.Sample = []int32{7, 8, 9, 4} })), want: "too_few_days dhcp_outdated, 10 days"},
		"the same, with a day in between on which nobody answered": {r: good(func(r *Range) {
			days(10, 99, func(s *Swept) { s.Sample = []int32{7, 8, 9, 4} })(r)
			days(9, 9, func(s *Swept) { s.Sample, s.Others = nil, 0 })(r)
		}), want: "too_few_days dhcp_outdated, 9 days"},
		"half of them are new": {r: good(days(10, 99, func(s *Swept) { s.Sample = []int32{7, 8, 3, 4} })), want: "free, 30 days"},
		// Fixed from b481fda: a move 33 days ago still invalidates DHCP said 60 days ago!
		"DHCP's part is from before that": {r: good(func(r *Range) { days(33, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r) }), want: "dhcp_outdated, 30 days"},
		"all_reachable is from before a network move 33 days ago": {r: noRouter(func(r *Range) {
			r.Reach.At = ago(60)
			days(33, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
		}), want: "nobody_says_reach dhcp_outdated, 30 days"},
		"same-day network move invalidates DHCP declared earlier that day": {r: good(func(r *Range) {
			// Eye moved to hq/eth0 on day today-32 (same day DHCP was declared at 09:00 UTC); days before had branch/eth0.
			r.DHCP.At = time.Unix(int64(today-32)*86400+9*3600, 0).UTC()
			days(33, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
		}), want: "dhcp_outdated, 30 days"},
		"same-day network move invalidates all_reachable declared earlier that day": {r: noRouter(func(r *Range) {
			r.Reach.At = time.Unix(int64(today-32)*86400+9*3600, 0).UTC()
			days(33, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
		}), want: "nobody_says_reach dhcp_outdated, 30 days"},
		"same-day gateway MAC swap invalidates all_reachable declared earlier that day": {r: noRouter(func(r *Range) {
			// Editor says all_reachable at 09:00 UTC on day today-10; gateway swaps on that same day.
			r.Reach.At = time.Unix(int64(today-10)*86400+9*3600, 0).UTC()
			days(11, 99, func(s *Swept) { s.Gateways = []string{"00:00:5e:00:53:99"} })(r)
		}), want: "nobody_says_reach, 30 days"},
		"empty sample days between move and declaration do not backdate move": {r: noRouter(func(r *Range) {
			// Day today-35: Network A; days today-34..today-33: empty sweeps; declaration on today-33 12:00 UTC; days today-32..today: Network B.
			r.DHCP.At = time.Unix(int64(today-33)*86400+12*3600, 0).UTC()
			r.Reach.At = time.Unix(int64(today-33)*86400+12*3600, 0).UTC()
			days(35, 99, func(s *Swept) { s.Sample = []int32{1, 2, 3, 4} })(r)
			days(33, 34, func(s *Swept) { s.Sample = nil })(r)
			days(0, 32, func(s *Swept) { s.Sample = []int32{7, 8, 9, 10} })(r)
		}), want: "nobody_says_reach dhcp_outdated, 30 days"},
		"empty place days between move and declaration do not backdate move": {r: good(func(r *Range) {
			r.DHCP.At = time.Unix(int64(today-33)*86400+12*3600, 0).UTC()
			days(35, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
			days(33, 34, func(s *Swept) { s.Places = nil })(r)
			days(0, 32, func(s *Swept) { s.Places = []string{"hq/eth0"} })(r)
		}), want: "dhcp_outdated, 30 days"},
		"DHCP declaration older than one year expires before history retention": {r: good(func(r *Range) {
			r.DHCP.At = ago(366)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps, Swept{On: today - 367, Net: network, Hours: allDay, Places: []string{"hq/eth0"}, Gateways: []string{"00:00:5e:00:53:01"}, Sample: []int32{1, 2, 3, 4}, Others: 3})
		}), want: "dhcp_outdated, 30 days"},
		"DHCP declaration within one year still holds": {r: good(func(r *Range) {
			r.DHCP.At = ago(365)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps, Swept{On: today - 366, Net: network, Hours: allDay, Places: []string{"hq/eth0"}, Gateways: []string{"00:00:5e:00:53:01"}, Sample: []int32{1, 2, 3, 4}, Others: 3})
		}), want: "free, 30 days"},
		"no comparable sweep before DHCP declaration does not count until confirmed": {r: good(func(r *Range) {
			// Remove the pre-declaration sweep at today-61 so no sweep with a place or sample precedes ago(60).
			without(60, 99)(r)
		}), want: "dhcp_outdated, 30 days"},
		"empty sweeps before DHCP declaration without place or sample do not count until confirmed": {r: good(func(r *Range) {
			without(60, 99)(r)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps, Swept{On: today - 62, Net: network, Hours: allDay})
		}), want: "dhcp_outdated, 30 days"},
		"no comparable sweep before all_reachable declaration does not count until confirmed": {r: noRouter(func(r *Range) {
			r.Reach.At = ago(50)
			without(50, 99)(r)
			r.DHCP.At = ago(10)
		}), want: "nobody_says_reach, 30 days"},
		"network A, two empty days, declaration, network B on day 99": {r: good(func(r *Range) {
			without(60, 400)(r)
			r.DHCP.At = ago(96)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps,
				Swept{On: today - 97, Net: network, Hours: allDay},
				Swept{On: today - 98, Net: network, Hours: allDay},
				Swept{On: today - 99, Net: network, Hours: allDay, Places: []string{"branch/eth0"}, Sample: []int32{7, 8, 9, 10}, Others: 4},
			)
		}), want: "dhcp_outdated, 30 days"},
		"network A, two empty days, declaration, network B on day 101": {r: good(func(r *Range) {
			without(60, 400)(r)
			r.DHCP.At = ago(98)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps,
				Swept{On: today - 99, Net: network, Hours: allDay},
				Swept{On: today - 100, Net: network, Hours: allDay},
				Swept{On: today - 101, Net: network, Hours: allDay, Places: []string{"branch/eth0"}, Sample: []int32{7, 8, 9, 10}, Others: 4},
			)
		}), want: "dhcp_outdated, 30 days"},
		"network A, two empty days, declaration, network B on day 300": {r: good(func(r *Range) {
			without(60, 400)(r)
			r.DHCP.At = ago(297)
			r.Eyes[0].Sweeps = append(r.Eyes[0].Sweeps,
				Swept{On: today - 298, Net: network, Hours: allDay},
				Swept{On: today - 299, Net: network, Hours: allDay},
				Swept{On: today - 300, Net: network, Hours: allDay, Places: []string{"branch/eth0"}, Sample: []int32{7, 8, 9, 10}, Others: 4},
			)
		}), want: "dhcp_outdated, 30 days"},
		"Monday morning laptops arrive (20 static + 80 laptops)": {r: good(func(r *Range) {
			for i := range r.Eyes[0].Sweeps {
				if i%7 == 0 || i%7 == 6 {
					r.Eyes[0].Sweeps[i].Sample = kmvSample(static20, nil)
				} else {
					r.Eyes[0].Sweeps[i].Sample = kmvSample(static20, laptops80)
				}
			}
		}), want: "free, 30 days"},
		"moved to a different 100-host network": {r: good(func(r *Range) {
			for i := range r.Eyes[0].Sweeps {
				if i < 10 {
					r.Eyes[0].Sweeps[i].Sample = kmvSample(otherNet100, nil)
				} else {
					r.Eyes[0].Sweeps[i].Sample = kmvSample(static20, nil)
				}
			}
		}), want: "too_few_days dhcp_outdated, 10 days"},
		"one shared MAC does not match a populated different network": {r: good(func(r *Range) {
			days(0, 9, func(s *Swept) { s.Sample = []int32{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16} })(r)
			days(10, 99, func(s *Swept) { s.Sample = []int32{4} })(r)
		}), want: "too_few_days dhcp_outdated, 10 days"},

		// DHCP.
		"nobody has said what DHCP gives out":    {r: good(func(r *Range) { r.DHCP = nil }), want: "dhcp_unknown, 30 days"},
		"an unknown DHCP server turned up":       {r: good(func(r *Range) { r.DHCP.Rogue = ago(3) }), want: "dhcp_outdated, 30 days"},
		"one turned up before somebody said it":  {r: good(func(r *Range) { r.DHCP.Rogue = ago(61) }), want: "free, 30 days"},
		"DHCP gave out an address outside of it": {r: good(func(r *Range) { r.DHCP.Outside = today - 5 }), want: "dhcp_outdated, 30 days"},
		"DHCP gave out one on the same day":      {r: good(func(r *Range) { r.DHCP.Outside = today - 60 }), want: "dhcp_outdated, 30 days"},
		"it did before somebody said it":         {r: good(func(r *Range) { r.DHCP.Outside = today - 61 }), want: "free, 30 days"},
		"said for another network, 10 days before": {r: good(func(r *Range) {
			r.DHCP.At = ago(20)
			days(10, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
		}), want: "too_few_days dhcp_outdated, 10 days"},

		// Behind a router.
		"no router of it is read":        {r: routed(func(r *Range) { r.Eyes[0].Routers = nil }), want: "router_unread too_few_days, 0 days"},
		"a second one isn't":             {r: routed(func(r *Range) { r.Eyes[0].Unread = true }), want: "router_unread, 30 days"},
		"it doesn't say when it started": {r: routed(func(r *Range) { r.Eyes[0].Routers[0].Starts = nil }), want: "router_startless, 30 days"},
		"it was read too seldom":         {r: routed(func(r *Range) { readOnly(r, hours(3)) }), want: "too_few_days, 0 days"},
		"it was only read before the sweeps": {r: routed(func(r *Range) {
			readOnly(r, hours(1, 9, 20))
			days(0, 99, func(s *Swept) { s.Hours = hours(1, 9, 20) })(r)
		}), want: "too_few_days, 0 days"},
		"it was read in the hour after": {r: routed(func(r *Range) {
			readOnly(r, hours(2, 10, 21))
			days(0, 99, func(s *Swept) { s.Hours = hours(1, 9, 20) })(r)
		}), want: "free, 30 days"},
		"after the last sweep of a day, it was read on the next": {r: routed(func(r *Range) {
			readOnly(r, hours(0, 2, 10))
			days(0, 99, func(s *Swept) { s.Hours = hours(1, 9, 23) })(r)
		}), want: "free, 30 days"},
		"it restarted between a sweep and the reading": {r: routed(func(r *Range) {
			readOnly(r, hours(2, 10, 21))
			days(0, 99, func(s *Swept) { s.Hours = hours(1, 9, 20) })(r)
			r.Eyes[0].Routers[0].Starts = append(r.Eyes[0].Routers[0].Starts, ago(5).Add(8*time.Hour+50*time.Minute))
		}), want: "free, 30 days"}, // that day doesn't count, and there are others
		"it restarted during the hour before a finish-bucketed sweep": {r: routed(func(r *Range) {
			// Sweep ends in hour 10 (could have begun at 09:58); restart at 09:59 invalidates hour 10 on every day.
			readOnly(r, hours(2, 11, 21))
			days(0, 99, func(s *Swept) { s.Hours = hours(1, 10, 20) })(r)
			for n := range 40 {
				d := time.Unix(int64(today-Day(n))*86400+9*3600+59*60, 0).UTC()
				r.Eyes[0].Routers[0].Starts = append(r.Eyes[0].Routers[0].Starts, d)
			}
		}), want: "too_few_days, 0 days"},
		"nobody knows about it before ten days ago": {r: routed(func(r *Range) { r.Eyes[0].Routers[0].Starts = []time.Time{ago(10)} }), want: "too_few_days, 10 days"},
		"it restarts all the time": {r: routed(func(r *Range) {
			for n := range 41 * 24 {
				r.Eyes[0].Routers[0].Starts = append(r.Eyes[0].Routers[0].Starts, now.Add(-time.Duration(41*24-n)*time.Hour))
			}
		}), want: "too_few_days, 0 days"},
		"it lists too few of those that answer": {r: routed(func(r *Range) { known(r, 10, 7) }), want: "router_other too_few_days, 0 days"},
		"it lists eight of ten":                 {r: routed(func(r *Range) { known(r, 10, 8) }), want: "free, 30 days"},
		"only two answer":                       {r: routed(func(r *Range) { known(r, 2, 2) }), want: "router_untested too_few_days, 0 days"},
		"one quiet Sunday does not poison 30 good days": {r: routed(func(r *Range) {
			r.Eyes[0].Coverage[network][today-3] = Coverage{Answered: 2, Known: 2}
		}), want: "free, 30 days"},
		"midnight UTC sweep before first router poll": {r: routed(func(r *Range) {
			r.Now = time.Date(2026, 12, 23, 0, 30, 0, 0, time.UTC)
			r.Eyes[0].Sweeps[0].Hours = hours(0)
			r.Eyes[0].Routers[0].Read[today] = 0
			r.Eyes[0].Coverage[network][today] = Coverage{Answered: 10, Known: 0}
		}), want: "free, 30 days"},
		"midnight UTC exemption ends after first router reading of today": {r: routed(func(r *Range) {
			r.Now = time.Date(2026, 12, 23, 0, 30, 0, 0, time.UTC)
			r.Eyes[0].Sweeps[0].Hours = hours(0)
			r.Eyes[0].Routers[0].Read[today] = hours(0)
			r.Eyes[0].Coverage[network][today] = Coverage{Answered: 10, Known: 0}
		}), want: "router_other, 30 days"},
		"midnight UTC exemption ends at 02:00 UTC even without a router reading": {r: routed(func(r *Range) {
			r.Now = time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)
			r.Eyes[0].Sweeps[0].Hours = hours(0)
			r.Eyes[0].Routers[0].Read[today] = 0
			r.Eyes[0].Coverage[network][today] = Coverage{Answered: 10, Known: 0}
		}), want: "router_other, 30 days"},
		"yesterday with poor router coverage still blocks": {r: routed(func(r *Range) {
			r.Eyes[0].Routers[0].Read[today-1] = 0
			r.Eyes[0].Coverage[network][today-1] = Coverage{Answered: 10, Known: 0}
		}), want: "router_other, 30 days"},
		"per-network coverage catches poorly observed half": {r: routed(func(r *Range) {
			a, b := netip.MustParsePrefix("192.0.2.0/25"), netip.MustParsePrefix("192.0.2.128/25")
			r.Networks = []netip.Prefix{a, b}
			r.Eyes[0].Coverage = map[netip.Prefix]map[Day]Coverage{a: {}, b: {}}
			for n := range Day(40) {
				r.Eyes[0].Coverage[a][today-n] = Coverage{Answered: 10, Known: 0}
				r.Eyes[0].Coverage[b][today-n] = Coverage{Answered: 90, Known: 90}
			}
		}), ip: netip.MustParseAddr("192.0.2.77"), want: "router_other too_few_days, 0 days"},

		// Kept from others, in the eye's own network.
		"one that's hidden only speaks for itself": {r: good(func(r *Range) { r.Eyes[0].Hidden = []Day{today} }), want: "free, 30 days"},
		"three are hidden":                         {r: good(func(r *Range) { r.Eyes[0].Hidden, r.Eyes[0].Listed = []Day{today, today, today - 3}, 30 }), want: "kept_apart, 30 days"},
		"three of many":                            {r: good(func(r *Range) { r.Eyes[0].Hidden, r.Eyes[0].Listed = []Day{today, today, today}, 31 }), want: "free, 30 days"},
		"they were hidden long ago":                {r: good(func(r *Range) { r.Eyes[0].Hidden, r.Eyes[0].Listed = []Day{today - 40, today - 40, today - 40}, 3 }), want: "free, 30 days"},
		"the router doesn't say whom it reaches":   {r: good(func(r *Range) { r.Eyes[0].Routers[0].Told = nil }), want: "nobody_says_reach, 30 days"},
		"it only says so since ten days ago": {r: good(func(r *Range) {
			for d := range r.Eyes[0].Routers[0].Told {
				if d < today-9 {
					r.Eyes[0].Routers[0].Told[d] = 0
				}
			}
		}), want: "too_few_days, 10 days"},
		"post-upgrade all_reachable stands in for pre-upgrade days": {r: good(func(r *Range) {
			r.Reach = &Said{ago(1)}
			for d := range r.Eyes[0].Routers[0].Told {
				if d < today-9 {
					r.Eyes[0].Routers[0].Told[d] = 0
				}
			}
		}), want: "free, 30 days"},
		"the router wasn't read for two weeks": {r: good(func(r *Range) { forget(r, 5, 18) }), want: "too_few_days, 5 days"},
		"a second router context stops reporting": {r: good(func(r *Range) {
			vrf := router()
			for n := range Day(15) {
				delete(vrf.Read, today-n)
				delete(vrf.Told, today-n)
			}
			r.Eyes[0].Routers = append(r.Eyes[0].Routers, vrf)
		}), want: "nobody_says_reach too_few_days, 23 days"},

		// Where no router can tell.
		"somebody says that all reach each other": {r: noRouter(nil), want: "free, 30 days"},
		"nobody says it":                {r: noRouter(func(r *Range) { r.Reach = nil }), want: "nobody_says_reach, 30 days"},
		"somebody said it 91 days ago":  {r: noRouter(func(r *Range) { r.Reach.At = ago(91) }), want: "nobody_says_reach, 30 days"},
		"only two others answer":        {r: noRouter(days(0, 99, func(s *Swept) { s.Others = 2 })), want: "too_few_days, 0 days"},
		"it's another network since":    {r: noRouter(days(10, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })), want: "too_few_days nobody_says_reach dhcp_outdated, 10 days"},
		"the gateway MAC changed since": {r: noRouter(days(10, 99, func(s *Swept) { s.Gateways = []string{"00:00:5e:00:53:99"} })), want: "nobody_says_reach, 30 days"},
		"the gateway MAC changed 33 days ago after all_reachable": {r: noRouter(func(r *Range) {
			r.Reach.At = ago(60)
			days(33, 99, func(s *Swept) { s.Gateways = []string{"00:00:5e:00:53:99"} })(r)
		}), want: "nobody_says_reach, 30 days"},
		"the gateway MAC changed before all_reachable": {r: noRouter(func(r *Range) {
			r.Reach.At = ago(5)
			days(10, 99, func(s *Swept) { s.Gateways = []string{"00:00:5e:00:53:99"} })(r)
		}), want: "free, 30 days"},
		"somebody was hidden all the same": {r: noRouter(func(r *Range) { r.Eyes[0].Hidden = []Day{today - 1} }), want: "nobody_says_reach, 30 days"},

		// Two eyes: each needs its own days, including one with zero sweeps.
		"the other one has been off for a month": {r: good(func(r *Range) {
			second := good(without(0, 30)).Eyes[0]
			r.Eyes = append(r.Eyes, second)
		}), want: "not_looked_at too_few_days, 9 days"},
		"the other one has zero sweeps": {r: good(func(r *Range) {
			second := Eye{Attached: true, Ranges: []netip.Prefix{network}, Routers: []Router{router()}}
			r.Eyes = append(r.Eyes, second)
		}), want: "not_looked_at too_few_days, 0 days"},
		"the first one has been off for a month": {r: good(func(r *Range) {
			r.Eyes = []Eye{good(without(0, 30)).Eyes[0], r.Eyes[0]}
		}), want: "not_looked_at too_few_days, 9 days"},
		"no eye has it": {r: good(func(r *Range) { r.Eyes = nil }), want: "not_looked_at, 0 days"},
	} {
		ip, sign := c.ip, Day(0)
		if !ip.IsValid() {
			ip = it
		}
		if c.sign > 0 {
			sign = today - Day(c.sign)
		}
		if got := text(c.r.Address(ip, sign)); got != c.want {
			t.Errorf("%s: %s, want %s", what, got, c.want)
		}
	}

	// ReliedOnReach is set only when counted days actually relied on Reach.
	if v := good(nil).Address(it, 0); v.ReliedOnReach {
		t.Error("router-verified verdict claims to have relied on Reach")
	}
	if v := noRouter(nil).Address(it, 0); !v.Free || !v.ReliedOnReach {
		t.Errorf("noRouter verdict: free=%v relied=%v", v.Free, v.ReliedOnReach)
	}
	rPre := good(func(r *Range) {
		r.Reach = &Said{ago(1)}
		for d := range r.Eyes[0].Routers[0].Told {
			if d < today-9 {
				r.Eyes[0].Routers[0].Told[d] = 0
			}
		}
	})
	if v := rPre.Address(it, 0); !v.Free || !v.ReliedOnReach {
		t.Errorf("pre-upgrade override verdict: free=%v relied=%v", v.Free, v.ReliedOnReach)
	}
}

func text(v Verdict) string {
	out := []string{}
	for _, l := range v.Lacks {
		out = append(out, string(l))
	}
	if v.Free {
		out = []string{"free"}
	}
	n := v.Count
	return strings.Join(out, " ") + ", " + itoa(n) + " days"
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}

func readOnly(r *Range, h uint32) {
	for d := range r.Eyes[0].Routers[0].Read {
		r.Eyes[0].Routers[0].Read[d] = h
	}
}

func forget(r *Range, from, to int) {
	for n := from; n <= to; n++ {
		delete(r.Eyes[0].Routers[0].Read, today-Day(n))
	}
}

func known(r *Range, answered, listed int) {
	for d := range r.Eyes[0].Coverage[network] {
		r.Eyes[0].Coverage[network][d] = Coverage{Answered: answered, Known: listed}
	}
}

// Whatever is taken away from what's known, an address that didn't look free doesn't begin to.
// Covers a second eye without sweeps, a context that disappears, a network that changed long ago, and days with and without laptops.
//
// It also covers what DHCP servers say themselves. All that anybody can stop to know is there, but one thing: nobody can miss a server that
// has never been heard of.
func TestKnowingLessNeverFreesAnAddress(t *testing.T) {
	t.Parallel()
	static20 := fakeHashes(11, 20)
	laptops80 := fakeHashes(12, 80)
	freed := 0
	for seed := range uint64(12000) {
		rnd := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // a test
		build := []func(func(*Range)) *Range{good, routed, noRouter}[rnd.IntN(3)]
		from := rnd.IntN(30)
		first := []func(*Range){
			func(*Range) {},
			without(from, from+rnd.IntN(8)),
			func(r *Range) { r.DHCP = nil },
			func(r *Range) { r.Eyes[0].Hidden = []Day{today, today, today}; r.Eyes[0].Listed = rnd.IntN(60) },
			days(from, from+rnd.IntN(10), func(s *Swept) { s.Hours = rnd.Uint32() & allDay }),
			// A second eye that may have few or zero sweeps.
			func(r *Range) {
				second := good(without(0, rnd.IntN(41))).Eyes[0]
				r.Eyes = append(r.Eyes, second)
			},
			// Two router contexts (e.g. default + VRF), one of which may be missing days.
			func(r *Range) {
				if len(r.Eyes[0].Routers) > 0 {
					vrf := router()
					if rnd.IntN(2) == 0 {
						for d := range rnd.IntN(20) {
							delete(vrf.Read, today-Day(d))
							delete(vrf.Told, today-Day(d))
						}
					}
					r.Eyes[0].Routers = append(r.Eyes[0].Routers, vrf)
				}
			},
			// A network that changed long ago (past 30 days, after DHCP.At).
			func(r *Range) {
				moveAt := 31 + rnd.IntN(8)
				days(moveAt, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
			},
			// Alternating days with laptops and quiet days without laptops.
			func(r *Range) {
				if !r.Eyes[0].Attached {
					return
				}
				for i := range r.Eyes[0].Sweeps {
					if i%2 == 0 {
						r.Eyes[0].Sweeps[i].Sample = kmvSample(static20, laptops80)
					} else {
						r.Eyes[0].Sweeps[i].Sample = kmvSample(static20, nil)
					}
				}
			},
			// Same-day network move or gateway swap on the day of DHCP/Reach declaration, or declaration near/past 1 year.
			func(r *Range) {
				d := 31 + rnd.IntN(6)
				at := time.Unix(int64(today-Day(d))*86400+int64(rnd.IntN(24))*3600, 0).UTC()
				switch rnd.IntN(3) {
				case 0:
					r.DHCP.At = at
					days(d+1, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
				case 1:
					if r.Reach != nil {
						r.Reach.At = at
						days(d+1, 99, func(s *Swept) { s.Gateways = []string{"00:00:5e:00:53:99"} })(r)
					}
				default:
					r.DHCP.At = ago(360 + rnd.IntN(15))
				}
			},
			// Empty sample or place days between a network move and a declaration.
			func(r *Range) {
				move := 31 + rnd.IntN(5)
				gap := 1 + rnd.IntN(3)
				decl := move + rnd.IntN(gap) + 1
				at := time.Unix(int64(today-Day(decl))*86400+12*3600, 0).UTC()
				r.DHCP.At = at
				if r.Reach != nil {
					r.Reach.At = at
				}
				if rnd.IntN(2) == 0 {
					days(move+gap+1, 99, func(s *Swept) { s.Sample = []int32{1, 2, 3, 4} })(r)
					days(move+1, move+gap, func(s *Swept) { s.Sample = nil })(r)
					days(0, move, func(s *Swept) { s.Sample = []int32{7, 8, 9, 10} })(r)
				} else {
					days(move+gap+1, 99, func(s *Swept) { s.Places = []string{"branch/eth0"} })(r)
					days(move+1, move+gap, func(s *Swept) { s.Places = nil })(r)
					days(0, move, func(s *Swept) { s.Places = []string{"hq/eth0"} })(r)
				}
			},
		}[rnd.IntN(11)]
		r := build(first)
		sign := Day(0)
		if rnd.IntN(3) == 0 {
			sign = today - Day(rnd.IntN(40))
		}
		var scopes []Scope
		var heard []Heard
		if seed%2 == 1 {
			scopes, heard = randomLists(rnd)
			if r.Lists = Lists(scopes, heard, now); rnd.IntN(4) != 0 {
				r.DHCP = nil // or it's somebody's word that counts, for as long as it does
			}
		}
		// An address that DHCP gives out doesn't look free either.
		free := func() (Verdict, bool) {
			v := r.Address(it, sign)
			given := !r.WordCounts(it) && slices.ContainsFunc(r.Lists, func(l List) bool { return l.Net.Contains(it) && l.Gives(it) })
			return v, v.Free && !given
		}
		before, wasFree := free()
		if wasFree && !r.WordCounts(it) {
			if why := notSaid(scopes, heard, it); why != "" {
				t.Fatalf("seed %d: the address looks free, though %s\n%+v\n%+v", seed, why, scopes, heard)
			}
			freed++
		}
		// Now somebody knows less.
		what := ""
		e := &r.Eyes[rnd.IntN(len(r.Eyes))]
		at := 0
		if len(e.Sweeps) > 0 {
			at = rnd.IntN(len(e.Sweeps))
		}
		if len(scopes) > 0 && rnd.IntN(3) != 0 {
			what, scopes, heard = lessOfLists(rnd, scopes, heard)
			r.Lists = Lists(scopes, heard, now)
			if after, isFree := free(); isFree && !wasFree {
				t.Fatalf("seed %d: %s, and the address looks free now; before that it was %s\n%+v\n%+v\n%s", seed, what, text(before), scopes, heard, text(after))
			}
			continue
		}
		switch rnd.IntN(11) {
		case 0:
			if len(e.Sweeps) > 0 {
				what, e.Sweeps = "a day is gone", slices.Delete(e.Sweeps, at, at+1)
			}
		case 1:
			if len(e.Sweeps) > 0 {
				what, e.Sweeps[at].Hours = "hours are gone", e.Sweeps[at].Hours&rnd.Uint32()
			}
		case 2:
			what, r.DHCP = "nobody knows about DHCP", nil
		case 3:
			what, r.Reach = "nobody says who reaches whom", nil
		case 4:
			what, r.Networks = "nobody knows the network", nil
		case 5:
			if len(e.Sweeps) > 0 {
				what, e.Sweeps[at].Others = "nobody knows who answered", 0
			}
		case 6:
			what = "a router isn't read on a day"
			for _, x := range e.Routers {
				delete(x.Read, today-Day(at))
				delete(x.Told, today-Day(at))
			}
		case 7:
			what, e.Sweeps = "all sweeps of an eye are gone", nil
		case 8:
			if len(e.Routers) > 0 {
				what = "one router context disappears completely"
				x := &e.Routers[rnd.IntN(len(e.Routers))]
				x.Read, x.Told = map[Day]uint32{}, map[Day]uint32{}
			}
		case 9:
			if len(e.Sweeps) > 0 {
				what, e.Sweeps[at].Sample = "the sample of a day is gone", nil
			}
		default:
			if len(e.Sweeps) > 0 {
				what, e.Sweeps[at].Places = "the place of a day is gone", nil
			}
		}
		if after, isFree := free(); isFree && !wasFree {
			t.Fatalf("seed %d: %s, and the address looks free now; before that it was %s\n%+v\n%+v\n%s", seed, what, text(before), scopes, heard, text(after))
		}
	}
	if freed < 100 {
		t.Errorf("only %d addresses looked free by a server's list, so this shows little", freed)
	}
}

func TestSweepHistoryByBlock(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix
	for _, wide := range []bool{false, true} {
		r := good(nil)
		e := &r.Eyes[0]
		e.Ranges = nil // coverage comes from sweeps, including an empty block
		original := e.Sweeps
		e.Sweeps = nil
		for n, s := range original {
			other := s
			other.Net = p("192.0.3.0/24")
			e.Sweeps = append(e.Sweeps, other)
			if n == 2 {
				s.Skipped = []netip.Prefix{p("192.0.2.64/26")}
			}
			if n == 5 {
				s.Net = p("192.0.2.128/25")
			}
			if n == 8 && wide {
				s.Net = p("192.0.0.0/16")
			}
			e.Sweeps = append(e.Sweeps, s)
		}
		full := *r
		full.Eyes = slices.Clone(r.Eyes)
		e.IndexSweeps()
		if (e.history == nil) != wide {
			t.Fatalf("unexpected index for wide=%t", wide)
		}
		if !wide {
			rows := e.history.At(it, e.Sweeps)
			if len(rows) != len(original) {
				t.Fatalf("got %d rows for one block", len(rows))
			}
			for i := range rows {
				if rows[i].On != original[i].On {
					t.Fatalf("sweep %d out of order", i)
				}
			}
		}
		for _, addr := range []string{"192.0.2.77", "192.0.2.151", "192.0.3.14", "192.0.4.15"} {
			ip := netip.MustParseAddr(addr)
			got, want := r.Address(ip, 0), full.Address(ip, 0)
			if !reflect.DeepEqual(got, want) || r.WordCounts(ip) != full.WordCounts(ip) {
				t.Errorf("wide=%t, %s: got %+v, want %+v", wide, ip, got, want)
			}
		}
	}
}
