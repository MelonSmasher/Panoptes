package api

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// stretchText says in one line what's in a stretch: "192.0.2.1-9 silent since 2026-11-03, 30 days, gap 2".
func stretchText(a *apiv1.AddressStretch) string {
	out := []string{a.GetFirst()}
	if a.GetLast() != a.GetFirst() {
		out[0] += "-" + a.GetLast()[strings.LastIndex(a.GetLast(), ".")+1:]
	}
	row := addressRow(netip.Addr{}, a)
	for i, what := range addressColumns {
		if i > 0 && row[i] != "" {
			out = append(out, map[string]string{"reason_on": "on ", "since": "since ", "days_looked": "days ", "longest_gap_days": "gap ", "last_seen": "seen "}[what]+row[i])
		}
	}
	return strings.TrimSpace(strings.Join(out, " "))
}

// The cases are those of the table in the design.
func TestWhatIsKnownOfAnAddress(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	today := dayOf(now)
	ip := netip.MustParseAddr("192.0.2.7")
	network := netip.MustParsePrefix("192.0.2.0/24")
	// on makes days on which all of the network was looked at, as so many days ago.
	on := func(ago ...int) (out []goneThrough) {
		for _, n := range ago {
			out = append(out, goneThrough{on: today - day(n), net: network}) //nolint:gosec // few
		}
		return out
	}
	from := func(first, last int) (ago []int) {
		for n := first; n <= last; n++ {
			ago = append(ago, n)
		}
		return ago
	}
	month := on(from(0, 40)...)
	without := func(looks []goneThrough, p string) (out []goneThrough) {
		for _, l := range looks {
			l.skipped = []netip.Prefix{netip.MustParsePrefix(p)}
			out = append(out, l)
		}
		return out
	}
	held := func(open bool, ago int) signsOf {
		return signsOf{device: ref{"srv", "srv-backup"}, mac: "00:00:5e:00:53:07", held: true, open: open, lastHeld: now.AddDate(0, 0, -ago)}
	}
	kept := &apiv1.Reservation{ReservationId: "r", Purpose: "rack 4", By: &apiv1.Named{Id: "kim", Name: "kim"}}
	letGo := func(seen, said int) signsOf {
		s := held(false, seen)
		s.letGo = now.AddDate(0, 0, -said)
		return s
	}
	for what, c := range map[string]struct {
		signs signsOf
		looks []goneThrough
		want  string
	}{
		"Panoptes has run for 3 days":                      {signsOf{}, on(0, 1, 2), "silent since 2026-12-21 days 3 gap 0"},
		"silent for all days there are":                    {signsOf{}, month, "silent since 2026-11-13 days 41 gap 0"},
		"the eye was off for a week":                       {signsOf{}, on(append(from(0, 9), from(17, 40)...)...), "silent since 2026-11-13 days 34 gap 7"},
		"today isn't over":                                 {signsOf{}, on(1, 2), "silent since 2026-12-21 days 2 gap 0"},
		"two eyes on the same day":                         {signsOf{}, append(on(0), on(0, 1)...), "silent since 2026-12-22 days 2 gap 0"},
		"nobody has looked since the day before yesterday": {signsOf{}, on(2, 3, 4), "unsure not_looked_at on 2026-12-21"},
		"nobody has ever looked":                           {signsOf{}, nil, "unsure not_looked_at"},
		"left out":                                         {signsOf{}, without(month, "192.0.2.0/28"), "unsure left_out"},
		"left out since yesterday":                         {signsOf{}, append(without(on(0, 1), "192.0.2.7/32"), on(from(2, 40)...)...), "unsure left_out on 2026-12-21"},
		"something next to it is left out":                 {signsOf{}, without(month, "192.0.2.8/32"), "silent since 2026-11-13 days 41 gap 0"},
		"an exclusion was lifted yesterday":                {signsOf{}, append(on(0, 1), without(on(from(2, 40)...), "192.0.2.7/32")...), "silent since 2026-12-22 days 2 gap 0"},
		"two eyes, and one leaves it out":                  {signsOf{}, append(without(on(0), "192.0.2.7/32"), on(0, 1)...), "silent since 2026-12-22 days 2 gap 0"},

		"a device has it": {held(true, 0), month, "in_use device srv srv-backup 00:00:5e:00:53:07 seen 2026-12-23T12:00:00Z"},
		"a device has it, and nobody has looked for long": {held(true, 60), nil, "in_use device srv srv-backup 00:00:5e:00:53:07 seen 2026-10-24T12:00:00Z"},
		"a device had it within the window":               {held(false, 30), month, "in_use device srv srv-backup 00:00:5e:00:53:07 seen 2026-11-23T12:00:00Z"},
		"a device had it before that":                     {held(false, 31), month, "had srv srv-backup 00:00:5e:00:53:07 seen 2026-11-22T12:00:00Z"},
		"a device had it years ago":                       {held(false, 900), month, "had srv srv-backup 00:00:5e:00:53:07 seen 2024-07-06T12:00:00Z"},
		"it's a router's":                                 {signsOf{own: apiv1.AddressStretch_HOLDER_ROUTER, ownName: "core-1"}, month, "in_use router core-1"},
		"somebody answered whom nobody knows":             {signsOf{seen: today - 3}, month, "in_use somebody on 2026-12-20"},
		"a device had it, and then somebody else":         {func() signsOf { s := held(false, 90); s.seen = today - 3; return s }(), month, "in_use somebody on 2026-12-20"},
		"somebody answered long ago":                      {signsOf{seen: today - 31}, month, "silent since 2026-11-23 days 31 gap 0"},

		"a router lists it":               {signsOf{listed: today - 1}, month, "unsure listed on 2026-12-22"},
		"a router listed it before":       {signsOf{listed: today - 35}, month, "silent since 2026-11-19 days 35 gap 0"},
		"somebody entered it by hand":     {signsOf{entered: today, listed: today, enteredMAC: "00:00:5e:00:53:09"}, month, "unsure entered on 2026-12-23 00:00:5e:00:53:09"},
		"DHCP gave it out":                {signsOf{leased: today - 5}, month, "unsure leased on 2026-12-18"},
		"others still ask for it":         {signsOf{asked: today - 1, asker: ref{"nb", "nb-finance-042"}, askerMAC: "00:00:5e:00:53:42"}, month, "unsure asked_for on 2026-12-22 nb nb-finance-042 00:00:5e:00:53:42"},
		"others don't ask any more":       {signsOf{asked: today - 31, asker: ref{"nb", "nb"}}, month, "silent since 2026-11-23 days 31 gap 0"},
		"something answers for others":    {signsOf{spokenFor: today - 2}, month, "unsure spoken_for on 2026-12-21"},
		"left out, and a router lists it": {signsOf{listed: today - 1}, without(month, "192.0.2.7/32"), "unsure listed on 2026-12-22"},

		"somebody has reserved it":                     {signsOf{reserved: kept}, month, "reserved rack 4 kim"},
		"it's reserved, and a router lists it":         {signsOf{reserved: kept, listed: today}, month, "reserved rack 4 kim"},
		"it's reserved, and somebody else has it":      {func() signsOf { s := held(true, 0); s.reserved = kept; return s }(), month, "in_use device srv srv-backup 00:00:5e:00:53:07 seen 2026-12-23T12:00:00Z rack 4 kim"},
		"it's reserved, and somebody had it":           {func() signsOf { s := held(false, 90); s.reserved = kept; return s }(), month, "had srv srv-backup 00:00:5e:00:53:07 seen 2026-09-24T12:00:00Z rack 4 kim"},
		"DHCP gives it out":                            {signsOf{dhcp: true}, month, "dhcp"},
		"DHCP gives it out, and somebody has it":       {func() signsOf { s := held(true, 0); s.dhcp = true; return s }(), month, "in_use device srv srv-backup 00:00:5e:00:53:07 seen 2026-12-23T12:00:00Z"},
		"whoever had it is gone for good":              {letGo(90, 10), month, "silent since 2026-12-13 days 11 gap 0"},
		"that was said today":                          {letGo(90, 0), month, "silent since 2026-12-23 days 1 gap 0"},
		"it was seen again after that":                 {letGo(90, 100), month, "had srv srv-backup 00:00:5e:00:53:07 seen 2026-09-24T12:00:00Z"},
		"it's gone for good, and a router still knows": {func() signsOf { s := letGo(90, 10); s.listed = today; return s }(), month, "unsure listed on 2026-12-23"},
	} {
		if got := stretchText(judge(ip, &c.signs, c.looks, now, 30)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", what, got, c.want)
		}
	}
	if got := stretchText(judge(ip, nil, month, now, 30)); got != "silent since 2026-11-13 days 41 gap 0" {
		t.Errorf("without any sign: %s", got)
	}
}

func TestPartsOfAListedRange(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"192.0.2.16/28":   "1: 192.0.2.16/28 to 192.0.2.16/28, 16 each",
		"192.0.2.0/24":    "1: 192.0.2.0/24 to 192.0.2.0/24, 256 each",
		"198.51.100.0/23": "2: 198.51.100.0/24 to 198.51.101.0/24, 256 each",
		"10.1.0.0/16":     "256: 10.1.0.0/24 to 10.1.255.0/24, 256 each",
		"192.0.2.7/32":    "1: 192.0.2.7/32 to 192.0.2.7/32, 1 each",
	} {
		all := blocksOf(netip.MustParsePrefix(text))
		if got := fmt.Sprintf("%d: %s to %s, %d each", len(all), all[0], all[len(all)-1], addressesIn(all[0])); got != want {
			t.Errorf("%s: %s, want %s", text, got, want)
		}
	}
}

// Most addresses share an answer. That must be the same as if each had been looked at by itself.
func TestManyAddressesShareAnAnswer(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	today := dayOf(now)
	p := netip.MustParsePrefix
	r := &listedRange{net: p("192.0.2.0/24"), now: now, window: 30, signs: map[netip.Addr]*signsOf{netip.MustParseAddr("192.0.2.9"): {listed: today}}}
	for n := range day(40) {
		r.looks = append(r.looks, goneThrough{on: today - n, net: p("192.0.0.0/16")})
		switch n {
		case 3:
			r.looks[3].skipped = []netip.Prefix{p("192.0.2.64/26"), p("198.51.100.0/24")}
		case 7:
			r.looks[7].net = p("192.0.2.128/25")
		case 8:
			r.looks[8].net = p("198.51.100.0/24")
		}
	}
	r.findSpecial()
	r.indexHistory()
	if len(r.special) != 2 {
		t.Errorf("special are %v", r.special)
	}
	different := map[string]bool{}
	for n := range 256 {
		ip := after(r.net.Addr(), n)
		got, want := stretchText(r.at(ip)), stretchText(judge(ip, r.signs[ip], r.looks, now, 30))
		if got != want {
			t.Errorf("%s: %s, and by itself %s", ip, got, want)
		}
		different[want] = true
	}
	if len(different) != 4 {
		t.Errorf("there are %d answers, and there should be 4: %v", len(different), different)
	}
}

func BenchmarkAddressesOfALargeRange(b *testing.B) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	r := &listedRange{net: netip.MustParsePrefix("10.1.0.0/16"), now: now, window: 30, signs: map[netip.Addr]*signsOf{}}
	for n := range day(400) {
		for range 2 {
			r.looks = append(r.looks, goneThrough{on: dayOf(now) - n, net: r.net, skipped: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/32"), netip.MustParsePrefix("10.1.9.0/28")}})
		}
	}
	for n := range 65536 / 8 {
		r.signs[after(r.net.Addr(), n*8)] = &signsOf{seen: dayOf(now) - 200}
	}
	r.findSpecial()
	r.indexHistory()
	for b.Loop() {
		for n := range 65536 {
			r.at(after(r.net.Addr(), n))
		}
	}
}

func TestRangeHistoryByBlock(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	p := netip.MustParsePrefix
	r := &listedRange{net: p("192.0.0.0/22"), now: now, window: 30}
	for n := range day(40) {
		r.looks = append(r.looks,
			goneThrough{on: dayOf(now) - n, net: p("192.0.0.0/24")},
			goneThrough{on: dayOf(now) - n, net: p("192.0.1.0/25"), skipped: []netip.Prefix{p("192.0.1.32/27")}},
			goneThrough{on: dayOf(now) - n, net: p("192.0.1.64/26")},
		)
	}
	r.findSpecial()
	r.indexHistory()
	if len(r.history) != 2 || len(r.specialByBlock) != 2 {
		t.Fatalf("got %d blocks", len(r.history))
	}
	for n := range addressesIn(r.net) {
		ip := after(r.net.Addr(), n)
		got, want := r.at(ip), judge(ip, nil, r.looks, now, 30)
		if !proto.Equal(got, want) {
			t.Fatalf("%s: got %v, want %v", ip, got, want)
		}
	}
}

// Two quiet stretches can share their cached details even when a known address separates them.
func TestStretchesKeepTheirOwnEnds(t *testing.T) {
	t.Parallel()
	p := netip.MustParsePrefix("192.0.2.0/29")
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	r := listedRange{net: p, now: now, window: 30, signs: map[netip.Addr]*signsOf{after(p.Addr(), 3): {seen: dayOf(now)}}}
	var spans []*apiv1.AddressStretch
	for n := range addressesIn(p) {
		ip := after(p.Addr(), n)
		spans = lengthened(spans, r.at(ip), ip)
	}
	if len(spans) != 3 || spans[0].GetFirst() != "192.0.2.0" || spans[0].GetLast() != "192.0.2.2" || spans[2].GetFirst() != "192.0.2.4" || spans[2].GetLast() != "192.0.2.7" {
		t.Fatalf("wrong stretch boundaries: %v", spans)
	}
	if cached := r.at(p.Addr()); cached.GetFirst() != "" || cached.GetLast() != "" {
		t.Errorf("a stretch changed the cached answer: %v", cached)
	}
}
