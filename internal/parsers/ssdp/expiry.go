package ssdp

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const (
	// defaultMaxAge is for announcements that don't say how long they last, though they have
	// to. It's the least that UPnP allows.
	defaultMaxAge = 30 * time.Minute

	// memory is how long a Tracker remembers a goodbye and a service that ended, in case an
	// older announcement is still on its way.
	memory = 24 * time.Hour

	// maxTracked bounds the memory of a Tracker, by an estimate in bytes. It holds more than
	// 20,000 ordinary services.
	maxTracked  = 8 << 20
	serviceSize = 256 // what a service or a goodbye costs, besides its USN
)

// Lease is how long a service lasts: one USN, announced for one address. The zero Lease is a
// service that nobody has announced.
//
// Messages can be applied in any order, and more than once: the newest announcement counts,
// by when it was observed.
type Lease struct {
	// Announced is when the newest announcement was heard.
	Announced time.Time
	// Expires is when that announcement's max-age runs out.
	Expires time.Time
	// Goodbye is when the newest goodbye was heard, and zero if there was none.
	Goodbye time.Time
}

// Heard returns the lease after a message that was observed at a time. The message has to be
// about the lease's service: an announcement with its USN and address, or a goodbye with its
// USN, which has no address. Other messages change nothing.
//
// A reflector's goodbye must not come here, because the device it's about may be on another
// network.
func (l Lease) Heard(at time.Time, e *envelopev1.SsdpEvent) Lease {
	switch {
	case SaysGoodbye(e):
		if at.After(l.Goodbye) {
			l.Goodbye = at
		}
	case Announces(e):
		age := defaultMaxAge
		if e.MaxAgeSeconds != nil {
			age = time.Duration(e.GetMaxAgeSeconds()) * time.Second
		}
		expires := at.Add(age)
		if l.Announced.IsZero() || at.After(l.Announced) || at.Equal(l.Announced) && expires.After(l.Expires) {
			l.Announced, l.Expires = at, expires
		}
	}
	return l
}

// Ends returns when the service ends if nothing more is heard, and whether that's because of a
// goodbye.
func (l Lease) Ends() (at time.Time, goodbye bool) {
	if l.Goodbye.Before(l.Announced) || !l.Goodbye.Before(l.Expires) {
		return l.Expires, false
	}
	return l.Goodbye, true
}

// Open reports whether the service is there at a time, as far as was heard.
func (l Lease) Open(now time.Time) bool {
	ends, _ := l.Ends()
	return !l.Announced.IsZero() && now.Before(ends)
}

// Service names a service in one address space.
type Service struct {
	USN  string // as Key returns it
	Addr netip.Addr
}

// Ended is a service that isn't there any more.
type Ended struct {
	Service
	At time.Time
	// Goodbye is true if the device said so, and false if its last announcement ran out.
	Goodbye bool
}

// Tracker follows the leases of all services in one address space. It has no clock: the driver
// passes each message to Heard with the time it was observed, and calls Advance at the time
// that Next returns. The order in which messages arrive makes no difference, as long as none
// is more than a day late.
//
// A tracker isn't safe for concurrent use.
type Tracker struct {
	limit, size int
	refused     uint64
	now         time.Time // of the last Advance
	services    map[Service]entry
	goodbyes    map[string]time.Time // the newest for each USN
}

type entry struct {
	Lease
	over bool // Advance has returned it, or it never began
}

// NewTracker returns an empty tracker.
func NewTracker() *Tracker { return newTracker(maxTracked) }

func newTracker(limit int) *Tracker {
	return &Tracker{limit: limit, services: map[Service]entry{}, goodbyes: map[string]time.Time{}}
}

// Refused returns how many times a service or a goodbye wasn't remembered because there was no
// room for it.
func (t *Tracker) Refused() uint64 { return t.refused }

// Heard takes in a message that was observed at a time. Messages can come late, in any order
// and more than once. An announcement without a USN or an address can't be told apart from
// others or belong to anyone, so it's ignored. As for a Lease, leave out reflectors' goodbyes.
func (t *Tracker) Heard(at time.Time, e *envelopev1.SsdpEvent) {
	usn := Key(e.GetUsn())
	if usn == "" {
		return
	}
	cost := serviceSize + len(usn)
	if SaysGoodbye(e) {
		// It has no address, so it ends the service at every address.
		for s, l := range t.services {
			if s.USN == usn {
				l.Lease = l.Heard(at, e)
				t.services[s] = l
			}
		}
		last, known := t.goodbyes[usn]
		if !known && !t.room(cost) {
			return
		}
		if at.After(last) {
			t.goodbyes[usn] = at
		}
		return
	}
	addr, ok := Addr(e)
	if !ok || !Announces(e) {
		return
	}
	s := Service{usn, addr}
	l, known := t.services[s]
	if !known {
		l.Goodbye = t.goodbyes[usn]
	}
	if !known && !t.room(cost) {
		return
	}
	l.Lease = l.Heard(at, e)
	// One that arrives so late that it's over never began.
	l.over = (l.over || !known) && !l.Open(t.now)
	t.services[s] = l
}

// room makes room for something, and reports whether there was any.
func (t *Tracker) room(cost int) bool {
	if t.size+cost > t.limit {
		t.refused++
		return false
	}
	t.size += cost
	return true
}

// Next returns when to call Advance again, which can be in the past. There's no such time if
// there are no services.
func (t *Tracker) Next() (next time.Time, ok bool) {
	for _, l := range t.services {
		if ends, _ := l.Ends(); !l.over && (!ok || ends.Before(next)) {
			next, ok = ends, true
		}
	}
	return next, ok
}

// Advance returns the services that have ended since the last call, in the order they did.
func (t *Tracker) Advance(now time.Time) []Ended {
	if now.After(t.now) {
		t.now = now
	}
	var ended []Ended
	for s, l := range t.services {
		at, goodbye := l.Ends()
		if t.now.Before(at) {
			continue
		}
		if !l.over {
			ended = append(ended, Ended{s, at, goodbye})
			l.over = true
			t.services[s] = l
		}
		if t.now.Sub(at) > memory {
			delete(t.services, s)
			t.size -= serviceSize + len(s.USN)
		}
	}
	for usn, at := range t.goodbyes {
		if t.now.Sub(at) > memory {
			delete(t.goodbyes, usn)
			t.size -= serviceSize + len(usn)
		}
	}
	slices.SortFunc(ended, func(a, b Ended) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.USN, b.USN), a.Addr.Compare(b.Addr))
	})
	return ended
}

// Services returns the leases of the services that haven't ended by the last Advance. The
// map is the caller's.
func (t *Tracker) Services() map[Service]Lease {
	open := map[Service]Lease{}
	for s, l := range t.services {
		if l.Open(t.now) {
			open[s] = l.Lease
		}
	}
	return open
}
