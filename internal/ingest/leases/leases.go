// Package leases takes in what DHCP servers say about their leases.
//
// A lease is the server's word that it has given an address to a MAC address, for some time. It lasts long after a device
// has gone, so it's no sign that anybody is there. It never opens, confirms or ends a binding. What it's good for are a
// name, which is what the client says about itself, and an address for devices that nobody sees using one.
//
// A server always sends its whole list, so its side has nothing to remember, and a list that's lost changes nothing for
// good. What it sent last is its word: what's missing has ended. Only leases of devices that are known are kept, the others
// are counted. Ingest gives the names to the devices (see names.go there).
package leases

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Post is a list of leases, or a part of one.
type Post struct {
	Form int
	// Check only tests the endpoint and the key. It is never an empty list.
	Check bool `json:"check,omitempty"`
	// Snapshot is the same in all parts of a list, and another one for each list. Part counts from 1 to Parts.
	Snapshot    string
	Part, Parts int
	// SentAt is what time it was on the server when the list was read.
	SentAt time.Time `json:"sent_at"`
	// Unread are the networks that couldn't be read. What was known of them stays.
	Unread []string
	Leases []Lease
	// Scopes are all networks that the server gives out addresses in. nil: this part, or this script, doesn't say. One part has them all.
	Scopes []Scope
	// From is the address that it came from. The server doesn't say it, so it isn't in what it sends.
	From netip.Addr `json:"-"`
}

// Lease is one lease as the server has it, or a reservation.
type Lease struct {
	MAC, IP, Name, State string
	Until                *time.Time
	// Network and ClientID are for other servers and for later. Nothing goes by them yet.
	Network  string
	ClientID string `json:"client_id"`
}

// The states of a lease.
const (
	active           = "active"
	reservedActive   = "reserved_active"
	reservedInactive = "reserved_inactive" // the address is set aside, and the client hasn't got it now
)

const (
	form = 1
	// leasesMost is how many a whole list can have, and partsMost how many parts.
	leasesMost, partsMost = 100000, 1000
	nameLongest           = 253
	// unreadMost is how many networks a list can say it couldn't read, over all of its parts.
	unreadMost = 10000
)

// Reasons for which a lease isn't used, for the settings page.
const (
	noMAC      = "no_mac"      // the client goes by something else, such as a DUID
	badAddress = "bad_address" // it's none, or not IPv4
	twice      = "twice"       // the address was in the list before
	visitors   = "visitors"    // it's in a network for visitors
	badEnd     = "bad_end"     // it ends in a year that nobody can write
)

var errPost = errors.New("leases: the post can't be read")

// row is a lease as it's kept.
type row struct {
	IP        netip.Addr   `json:"ip"`
	MAC       identity.MAC `json:"-"`
	HW        string       `json:"mac"`
	Name      string       `json:"name"`
	State     string       `json:"state"`
	Until     *time.Time   `json:"until_at"`
	Changed   *time.Time   `json:"changed_at"`
	Confirmed time.Time    `json:"-"`
}

// read checks a post. What's wrong with one lease is about that one alone.
func read(p Post) (list []row, unread []netip.Prefix, refused map[string]int, err error) {
	if p.Check || p.Form != form || p.SentAt.IsZero() || p.Snapshot == "" || len(p.Snapshot) > 64 || !printable(p.Snapshot) ||
		p.Parts < 1 || p.Parts > partsMost || p.Part < 1 || p.Part > p.Parts || len(p.Leases) > leasesMost || len(p.Unread) > unreadMost {
		return nil, nil, nil, errPost
	}
	for _, text := range p.Unread {
		n, err := netip.ParsePrefix(text)
		if err != nil || !n.Addr().Is4() || n.Bits() == 0 || n != n.Masked() {
			return nil, nil, nil, errPost // nobody knows then what has to stay
		}
		unread = append(unread, n)
	}
	if p.Parts == 1 && len(p.Leases) == 0 && len(unread) == 0 {
		return nil, nil, nil, errPost // a server without a single lease has more likely not been read
	}
	refused = map[string]int{}
	seen := map[netip.Addr]bool{}
	for _, l := range p.Leases {
		ip, ipErr := netip.ParseAddr(l.IP)
		mac, macErr := identity.ParseMAC(l.MAC)
		state := cmp.Or(l.State, active)
		switch {
		case ipErr != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() || !slices.Contains([]string{active, reservedActive, reservedInactive}, state):
			refused[badAddress]++
			continue
		case seen[ip]:
			refused[twice]++
			continue
		case macErr != nil || mac.IsZero() || mac[0]&1 != 0:
			refused[noMAC]++
			continue
		case l.Until != nil && (l.Until.UTC().Year() < 1 || l.Until.UTC().Year() > 9999):
			refused[badEnd]++
			continue
		}
		seen[ip] = true
		r := row{IP: ip, MAC: mac, HW: mac.String(), Name: clean(l.Name), State: state}
		if state == reservedInactive {
			r.Name = "" // whoever has set the address aside has typed that in, and not the client
		}
		if l.Until != nil {
			t := l.Until.UTC().Truncate(time.Second)
			r.Until = &t
		}
		list = append(list, r)
	}
	return list, unread, refused, nil
}

// declined is what Windows calls an address that a client has found in use.
var declined = regexp.MustCompile(`(?i)^bad_address$`)

// clean returns a name without what doesn't belong in one, or "" if nobody could use it.
func clean(name string) string {
	name = strings.TrimRight(strings.TrimSpace(name), ". ") // as the engine has it, however many there are
	if len(name) > nameLongest || name == "*" || declined.MatchString(name) || !printable(name) {
		return ""
	}
	return name
}

func printable(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError })
}

// compare works out what has changed since a server's list before. That one was here at before, or never. What's in one of the
// unread networks stays. Confirm only the unchanged leases the server actually read.
//
// A lease that's new, or has another name, has come between the two lists. Which of the two moments is closer nobody
// knows, so it dates from the one before: then nobody takes it for newer than it is.
func compare(was map[netip.Addr]row, said []row, unread []netip.Prefix, before *time.Time) (put []row, gone, confirm []netip.Addr) {
	still, there := map[netip.Addr]bool{}, map[netip.Prefix]bool{}
	for _, n := range unread {
		there[n] = true
	}
	stays := func(ip netip.Addr) bool {
		for bits := 1; bits <= 32 && len(there) > 0; bits++ {
			if n, err := ip.Prefix(bits); err == nil && there[n] {
				return true
			}
		}
		return false
	}
	for _, r := range said {
		still[r.IP] = true
		o, had := was[r.IP]
		r.Changed = before
		if had {
			// The server may have missed this network for several lists.
			r.Changed = &o.Confirmed
			if o.MAC == r.MAC && o.Name == r.Name {
				r.Changed = o.Changed
			}
		}
		if !had || !r.equal(o) {
			put = append(put, r)
		} else {
			confirm = append(confirm, r.IP)
		}
	}
	for ip := range was {
		if !still[ip] && !stays(ip) {
			gone = append(gone, ip)
		}
	}
	slices.SortFunc(gone, netip.Addr.Compare)
	return put, gone, confirm
}

func (r row) equal(o row) bool {
	same := func(a, b *time.Time) bool { return a == b || a != nil && b != nil && a.Equal(*b) }
	return r.MAC == o.MAC && r.Name == o.Name && r.State == o.State && same(r.Until, o.Until) && same(r.Changed, o.Changed)
}

// parse reads the JSON of a post.
func parse(text []byte) (Post, error) {
	var p Post
	if json.Unmarshal(text, &p) != nil {
		return p, errPost
	}
	return p, nil
}
