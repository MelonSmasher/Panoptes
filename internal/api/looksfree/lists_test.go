package looksfree

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// What a server gives out is its range, without what it leaves out, and with what it sets aside.
func TestWhatAServerGivesOut(t *testing.T) {
	t.Parallel()
	ips := func(text string) (out []netip.Addr) {
		for _, f := range strings.Fields(text) {
			out = append(out, netip.MustParseAddr("192.0.2."+f))
		}
		return out
	}
	spans := func(firsts, lasts []netip.Addr) (out []Span) {
		for i := range firsts {
			out = append(out, Span{firsts[i], lasts[i]})
		}
		return out
	}
	for _, c := range []struct{ from, firsts, lasts, kept, want string }{
		{"10 20", "", "", "", "10-20"},
		{"10 20", "12", "14", "", "10-11 15-20"},
		{"10 20", "10 20", "12 20", "", "13-19"},
		{"10 20", "5", "30", "", ""},
		{"10 20", "14 12", "18 15", "", "10-11 19-20"},
		{"10 20", "1 21", "9 30", "", "10-20"},
		{"10 20", "", "", "15 9 22", "9-20 22-22"},
		{"10 20", "12", "14", "13", "10-11 13-13 15-20"},
		{"10 20", "5", "30", "200 7", "7-7 200-200"},
	} {
		a := ips(c.from)
		var got []string
		for _, s := range Joined(Scope{All: Span{a[0], a[1]}, Excluded: spans(ips(c.firsts), ips(c.lasts)), Kept: ips(c.kept)}.given()) {
			got = append(got, fmt.Sprintf("%d-%d", s.First.As4()[3], s.Last.As4()[3]))
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
	all := Span{netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")}
	if got := Joined([]Span{all, all}); len(got) != 1 || got[0] != all {
		t.Error(got)
	}
}

// randomLists makes up what some DHCP servers have said about networks around the address: when, how much of it, and who else is known there.
func randomLists(rnd *rand.Rand) (scopes []Scope, heard []Heard) {
	nets := []string{"192.0.2.0/24", "192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25", "192.0.2.0/23"}
	near := func() netip.Addr {
		return netip.AddrFrom4([4]byte{192, 0, 2, byte(max(1, int(it.As4()[3])+rnd.IntN(9)-4))})
	}
	span := func() Span {
		a, b := near(), near()
		if b.Less(a) {
			a, b = b, a
		}
		return Span{a, b}
	}
	since := func() time.Time {
		return []time.Time{now.Add(-10 * time.Minute), now.Add(-10 * time.Minute), now.Add(-50 * time.Minute), now.Add(-2 * time.Hour), {}, now.Add(time.Hour)}[rnd.IntN(6)]
	}
	for i := range 1 + rnd.IntN(3) {
		id := fmt.Sprint("s", i)
		for range 1 + rnd.IntN(2) {
			s := Scope{Server: id, Name: strings.ToUpper(id), Net: netip.MustParsePrefix(nets[rnd.IntN(len(nets))]).Masked(), Said: since(), Off: rnd.IntN(6) == 0, Shared: rnd.IntN(6) == 0, All: span()}
			// No server lets anybody make two networks that overlap.
			if slices.ContainsFunc(scopes, func(o Scope) bool { return o.Server == id && o.Net.Overlaps(s.Net) }) {
				continue
			}
			for range rnd.IntN(3) {
				s.Excluded = append(s.Excluded, span())
			}
			for range rnd.IntN(2) {
				s.Kept = append(s.Kept, near())
			}
			scopes = append(scopes, s)
		}
		if rnd.IntN(3) == 0 {
			heard = append(heard, Heard{Net: netip.MustParsePrefix(nets[rnd.IntN(len(nets))]), Server: id, Name: strings.ToUpper(id), At: now.Add(-time.Duration(rnd.IntN(100)) * time.Minute)})
		}
	}
	if rnd.IntN(8) == 0 {
		heard = append(heard, Heard{Net: netip.MustParsePrefix(nets[rnd.IntN(len(nets))]), Name: "192.0.2.9", At: now})
	}
	return scopes, heard
}

// notSaid is the rule itself, in the plainest way: an address looks free by the servers' lists only if every DHCP server that's known for its
// network has said everything about that network, completely and within the hour. It returns why that's not so, or "".
func notSaid(scopes []Scope, heard []Heard, ip netip.Addr) string {
	lately := func(s Scope) bool { return now.Sub(s.Said) < time.Hour && s.Said.Sub(now) <= 5*time.Minute }
	some := false
	for _, s := range scopes {
		if !s.Net.Contains(ip) {
			continue
		}
		if !lately(s) {
			return s.Name + " hasn't said everything lately"
		}
		if s.Off {
			continue
		}
		some = true
		left := slices.ContainsFunc(s.Excluded, func(x Span) bool { return x.First.Compare(ip) <= 0 && ip.Compare(x.Last) <= 0 })
		if slices.Contains(s.Kept, ip) || s.All.First.Compare(ip) <= 0 && ip.Compare(s.All.Last) <= 0 && !left {
			return s.Name + " gives it out"
		}
		if s.Shared && !slices.ContainsFunc(scopes, func(o Scope) bool { return o.Server != s.Server && o.Net == s.Net && !o.Off }) {
			return "nobody knows the partner of " + s.Name
		}
	}
	for _, h := range heard {
		if h.Net.Contains(ip) && !slices.ContainsFunc(scopes, func(s Scope) bool {
			return s.Server == h.Server && s.Net.Contains(ip) && lately(s) && (!s.Off || h.At.Before(s.Said))
		}) {
			return h.Name + " is heard there, and says nothing about it"
		}
	}
	if !some {
		return "nobody says anything"
	}
	return ""
}

// lessOfLists takes something away from what's known of the servers.
func lessOfLists(rnd *rand.Rand, scopes []Scope, heard []Heard) (string, []Scope, []Heard) {
	scopes, heard = slices.Clone(scopes), slices.Clone(heard)
	s := &scopes[rnd.IntN(len(scopes))]
	switch rnd.IntN(6) {
	case 0:
		s.Said = now.Add(-2 * time.Hour)
		return "a server has gone quiet", scopes, heard
	case 1:
		s.Said = time.Time{}
		return "a server has only said a part", scopes, heard
	case 2:
		s.Excluded = nil
		return "a server doesn't say what it leaves out", scopes, heard
	case 3:
		// It still has leases there, or an eye hears it. So it's known, and what it says isn't.
		heard = append(heard, Heard{Net: s.Net, Server: s.Server, Name: s.Name, At: now})
		id := s.Server
		return "a server says nothing about any network", slices.DeleteFunc(scopes, func(s Scope) bool { return s.Server == id }), heard
	case 4:
		heard = append(heard, Heard{Net: s.Net, Server: s.Server, Name: s.Name, At: now})
		net, id := s.Net, s.Server
		return "a server says nothing about a network", slices.DeleteFunc(scopes, func(s Scope) bool { return s.Net == net && s.Server == id }), heard
	}
	if len(heard) > 0 {
		heard[rnd.IntN(len(heard))].Server = ""
	}
	return "nobody knows which server it is that an eye hears", scopes, heard
}

// The cases that a reader found, each as a line of its own.
func TestOneServerNeverSpeaksForAnother(t *testing.T) {
	t.Parallel()
	const all, half = "192.0.2.0/24", "192.0.2.128/25"
	lately, long := now.Add(-10*time.Minute), now.Add(-3*time.Hour)
	ip := netip.MustParseAddr("192.0.2.200")
	scope := func(id, net, from, to string, said time.Time, change ...func(*Scope)) Scope {
		s := Scope{Server: id, Name: id, Net: netip.MustParsePrefix(net), All: Span{netip.MustParseAddr("192.0.2." + from), netip.MustParseAddr("192.0.2." + to)}, Said: said}
		for _, f := range change {
			f(&s)
		}
		return s
	}
	off := func(s *Scope) { s.Off = true }
	shared := func(s *Scope) { s.Shared = true }
	one := scope("one", all, "10", "100", lately)
	heard := func(id string, at time.Time) Heard {
		return Heard{Net: netip.MustParsePrefix(all), Server: id, Name: "heard " + id, At: at}
	}
	for what, c := range map[string]struct {
		scopes []Scope
		heard  []Heard
		want   Lack
		others string
	}{
		"one that has said all of it":                        {[]Scope{one}, nil, "", ""},
		"nobody":                                             {nil, nil, DHCPUnknown, ""},
		"one that has said it long ago":                      {[]Scope{scope("one", all, "10", "100", long)}, nil, DHCPOutdated, "one"},
		"one that has only said a part":                      {[]Scope{scope("one", all, "10", "100", time.Time{})}, nil, DHCPOutdated, "one"},
		"one that says it from the future":                   {[]Scope{scope("one", all, "10", "100", now.Add(24*time.Hour))}, nil, DHCPOutdated, "one"},
		"it's switched off":                                  {[]Scope{scope("one", all, "10", "100", lately, off)}, nil, DHCPUnknown, ""},
		"another one, long ago":                              {[]Scope{one, scope("two", all, "130", "250", long)}, nil, DHCPOther, "two"},
		"another one, long ago, for the half with it":        {[]Scope{one, scope("two", half, "130", "250", long)}, nil, DHCPOther, "two"},
		"another one that said long ago that it's off":       {[]Scope{one, scope("two", all, "130", "250", long, off)}, nil, DHCPOther, "two"},
		"another one that says that it's off":                {[]Scope{one, scope("two", all, "130", "250", lately, off)}, nil, "", ""},
		"another one that has a part":                        {[]Scope{one, scope("two", all, "130", "190", lately)}, nil, "", ""},
		"a partner that nobody knows":                        {[]Scope{scope("one", all, "10", "100", lately, shared)}, nil, DHCPOther, ""},
		"a partner that says that it's off":                  {[]Scope{scope("one", all, "10", "100", lately, shared), scope("two", all, "10", "100", lately, shared, off)}, nil, DHCPOther, ""},
		"both partners":                                      {[]Scope{scope("one", all, "10", "100", lately, shared), scope("two", all, "10", "100", lately, shared)}, nil, "", ""},
		"an eye hears it":                                    {[]Scope{one}, []Heard{heard("one", now)}, "", ""},
		"an eye hears somebody":                              {[]Scope{one}, []Heard{heard("", now)}, DHCPOther, "heard "},
		"an eye hears one that only sends other networks":    {[]Scope{one}, []Heard{heard("two", now)}, DHCPOther, "heard two"},
		"an eye hears one that has only said the half of it": {[]Scope{one, scope("two", half, "130", "190", lately)}, []Heard{heard("two", now)}, DHCPOther, "heard two"},
		"an eye hears one that has a larger network":         {[]Scope{one, scope("two", "192.0.2.0/23", "130", "190", lately)}, []Heard{heard("two", now)}, "", ""},
		"an eye heard one before it said that it's off":      {[]Scope{one, scope("two", all, "130", "250", lately, off)}, []Heard{heard("two", long)}, "", ""},
		"an eye hears one that says that it's off":           {[]Scope{one, scope("two", all, "130", "250", lately, off)}, []Heard{heard("two", now)}, DHCPOther, "heard two"},
		"an eye hears one in a larger network":               {[]Scope{one}, []Heard{{Net: netip.MustParsePrefix("192.0.2.0/23"), Server: "one", Name: "heard one", At: now}}, "", ""},
	} {
		r := &Range{Now: now, Lists: Lists(c.scopes, c.heard, now)}
		var others []string
		for _, l := range r.Lists {
			others = append(others, l.Others...)
		}
		if got := r.listed(ip, DHCPUnknown); got != c.want || strings.Join(others, "+") != c.others {
			t.Errorf("%s: %q by %q, want %q by %q", what, got, others, c.want, c.others)
		}
	}
}

func TestPartsOfAList(t *testing.T) {
	t.Parallel()
	span := func(a, b string) Span { return Span{netip.MustParseAddr(a), netip.MustParseAddr(b)} }
	l := List{Spans: []Span{span("10.0.0.5", "10.0.0.9"), span("10.0.0.250", "10.0.2.7"), span("10.0.2.9", "10.0.2.9")}}
	for p, want := range map[string]string{
		"10.0.0.0/24": "[{10.0.0.5 10.0.0.9} {10.0.0.250 10.0.0.255}]", "10.0.1.0/24": "[{10.0.1.0 10.0.1.255}]", "10.0.2.0/24": "[{10.0.2.0 10.0.2.7} {10.0.2.9 10.0.2.9}]",
		"10.0.2.9/32": "[{10.0.2.9 10.0.2.9}]", "10.0.2.8/32": "[]", "10.0.3.0/24": "[]",
	} {
		if got := fmt.Sprint(l.Within(netip.MustParsePrefix(p))); got != want {
			t.Errorf("%s: %s, want %s", p, got, want)
		}
	}
	for ip, want := range map[string]bool{"10.0.0.4": false, "10.0.0.5": true, "10.0.0.9": true, "10.0.0.10": false, "10.0.1.77": true, "10.0.2.8": false, "10.0.2.9": true, "10.0.2.10": false} {
		if l.Gives(netip.MustParseAddr(ip)) != want {
			t.Errorf("whether it gives out %s", ip)
		}
	}
}
