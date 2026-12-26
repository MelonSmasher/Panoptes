package leases

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

var start = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

func at(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }

const macA, macB = "00:00:5e:00:53:0a", "00:00:5e:00:53:0b"

// server is a made-up DHCP server, and what's kept of it.
type server struct {
	*testing.T
	rows   map[netip.Addr]row
	before *time.Time
}

// says has the server send its list, and returns how many rows that changes.
func (s *server) says(minute int, list []row, unread ...string) int {
	s.Helper()
	var nets []netip.Prefix
	for _, n := range unread {
		nets = append(nets, netip.MustParsePrefix(n))
	}
	put, gone, confirm := compare(s.rows, list, nets, s.before)
	t := at(minute)
	for _, ip := range confirm {
		r := s.rows[ip]
		r.Confirmed = t
		s.rows[ip] = r
	}
	for _, r := range put {
		r.Confirmed = t
		s.rows[r.IP] = r
	}
	for _, ip := range gone {
		delete(s.rows, ip)
	}
	s.before = &t
	return len(put) + len(gone)
}

func (s *server) changed(ip string, want ...int) {
	s.Helper()
	r, ok := s.rows[netip.MustParseAddr(ip)]
	if got := r.Changed; !ok || (got == nil) != (len(want) == 0) || got != nil && !got.Equal(at(want[0])) {
		s.Errorf("%s has changed at %v (it's there: %v), want %v", ip, got, ok, want)
	}
}

func of(ip, hw, name string, until int) row {
	m, err := identity.ParseMAC(hw)
	if err != nil {
		panic(err)
	}
	t := at(until)
	return row{IP: netip.MustParseAddr(ip), MAC: m, HW: hw, Name: name, State: active, Until: &t}
}

// What's new in a list has come since the one before, so it dates from that one. Nobody knows how old the first one is.
func TestSinceWhenAServerSaysSomething(t *testing.T) {
	t.Parallel()
	s := &server{t, map[netip.Addr]row{}, nil}
	s.says(0, []row{of("192.0.2.5", macA, "pc1", 480)})
	s.changed("192.0.2.5")
	if n := s.says(15, []row{of("192.0.2.5", macA, "pc1", 480)}); n != 0 {
		t.Errorf("the same again changes %d rows", n)
	}
	s.says(30, []row{of("192.0.2.5", macA, "pc1", 700)}) // it lasts longer now, and that says nothing about the name
	s.changed("192.0.2.5")
	s.says(45, []row{of("192.0.2.5", macA, "other", 700), of("192.0.2.6", macB, "pc2", 700)})
	s.changed("192.0.2.5", 30)
	s.changed("192.0.2.6", 30)
	s.says(60, []row{of("192.0.2.5", macB, "pc2", 700)}) // the address goes to somebody else
	s.changed("192.0.2.5", 45)
	if len(s.rows) != 1 {
		t.Errorf("a lease that isn't in the list any more is still there: %v", s.rows)
	}
}

func TestANetworkThatCouldNotBeRead(t *testing.T) {
	t.Parallel()
	s := &server{t, map[netip.Addr]row{}, nil}
	both := []row{of("192.0.2.5", macA, "pc1", 480), of("198.51.100.5", macB, "pc2", 480)}
	s.says(0, both)
	if n := s.says(15, both[:1], "198.51.100.0/24"); n != 0 || len(s.rows) != 2 {
		t.Errorf("a network that couldn't be read loses its leases: %v", s.rows)
	}
	if !s.rows[both[0].IP].Confirmed.Equal(at(15)) || !s.rows[both[1].IP].Confirmed.Equal(at(0)) {
		t.Error("only the network that was read should have a new confirmation")
	}
	s.says(30, both[:1])
	if len(s.rows) != 1 {
		t.Errorf("a lease that has ended is still there: %v", s.rows)
	}
}

func TestReadAPost(t *testing.T) {
	t.Parallel()
	ok := Lease{IP: "192.0.2.5", MAC: "00-00-5E-00-53-0A", Name: "pc1.example.org."}
	post := func(change func(*Post)) Post {
		p := Post{Form: 1, Snapshot: "x", Part: 1, Parts: 1, SentAt: start, Leases: []Lease{ok}}
		if change != nil {
			change(&p)
		}
		return p
	}
	list, _, refused, err := read(post(nil))
	if err != nil || len(refused) > 0 || len(list) != 1 || list[0].Name != "pc1.example.org" || list[0].HW != macA || list[0].State != active || list[0].Until != nil {
		t.Fatalf("read %+v, refused %v, %v", list, refused, err)
	}
	for name, change := range map[string]func(*Post){
		"another form":             func(p *Post) { p.Form = 2 },
		"no time":                  func(p *Post) { p.SentAt = time.Time{} },
		"no name for the list":     func(p *Post) { p.Snapshot = "" },
		"part 3 of 2":              func(p *Post) { p.Part, p.Parts = 3, 2 },
		"part 0":                   func(p *Post) { p.Part = 0 },
		"too many parts":           func(p *Post) { p.Parts = partsMost + 1 },
		"not a single lease":       func(p *Post) { p.Leases = nil },
		"a network that isn't one": func(p *Post) { p.Unread = []string{"192.0.2.5/24"} },
		"everything unread":        func(p *Post) { p.Unread = []string{"0.0.0.0/0"} },
		"too many unread":          func(p *Post) { p.Unread = slices.Repeat([]string{"192.0.2.0/24"}, unreadMost+1) },
	} {
		if _, _, _, err := read(post(change)); err == nil {
			t.Errorf("%s is taken", name)
		}
	}
	never := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -5*3600))
	for name, tt := range map[string]struct {
		lease Lease
		why   string
	}{
		"no address":                 {Lease{IP: "x", MAC: macA}, badAddress},
		"IPv6":                       {Lease{IP: "2001:db8::5", MAC: macA}, badAddress},
		"another state":              {Lease{IP: "192.0.2.6", MAC: macA, State: "declined"}, badAddress},
		"the same address again":     {Lease{IP: "192.0.2.5", MAC: macB}, twice},
		"a DUID":                     {Lease{IP: "192.0.2.6", MAC: "ff-12-34-56-78-00-01-00-01-2a-2b-2c-2d"}, noMAC},
		"only another identifier":    {Lease{IP: "192.0.2.6", ClientID: "01"}, noMAC},
		"a MAC address for a group":  {Lease{IP: "192.0.2.6", MAC: "01:00:5e:00:00:01"}, noMAC},
		"an end in the year 10000":   {Lease{IP: "192.0.2.6", MAC: macB, Until: &never}, badEnd},
		"the MAC address of nothing": {Lease{IP: "192.0.2.6", MAC: "00:00:00:00:00:00"}, noMAC},
	} {
		list, _, refused, err := read(post(func(p *Post) { p.Leases = append(p.Leases, tt.lease) }))
		if err != nil || refused[tt.why] != 1 || len(list) != 1 {
			t.Errorf("%s: refused %v, kept %d, %v", name, refused, len(list), err)
		}
	}
	unused := Lease{IP: "192.0.2.6", MAC: macB, Name: "Typed in by somebody", State: reservedInactive}
	list, _, _, err = read(post(func(p *Post) { p.Leases = append(p.Leases, unused) }))
	if i := slices.IndexFunc(list, func(r row) bool { return r.HW == macB }); err != nil || i < 0 || list[i].Name != "" || list[i].State != reservedInactive {
		t.Errorf("a reservation that nobody uses is %+v, %v", list, err)
	}
}

func TestNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		" pc1. ": "pc1", "pc1.. .": "pc1", "*": "", "BAD_ADDRESS": "", "bad_address": "", "a\x00b": "", "\xff": "", "a\u202eb": "", "Anna's Laptop": "Anna's Laptop", strings.Repeat("a", 254): "",
	} {
		if got := clean(name); got != want {
			t.Errorf("%q becomes %q, want %q", name, got, want)
		}
	}
}
