package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// The reasons for a location to end, as location_history has them.
const (
	endMoved          = "moved"
	endRewired        = "rewired"
	endRemoved        = "removed"
	endRetired        = "retired"
	endInfrastructure = "infrastructure"
)

// located is a location as it's stored.
type located struct {
	topology.Location
	// Switch is the switch's ID in the inventory.
	Switch  string
	Current bool
	// LastKnownVLAN and LastKnownVLANAt remember the VLAN last confirmed at this port while
	// VLAN is 0 (unknown). They are only used to compare once the VLAN is known again, never
	// stored or displayed as the current VLAN.
	LastKnownVLAN   uint32
	LastKnownVLANAt time.Time
	// Exact says that it was plugged in there when it got there, by what was known then, and not only somewhere behind. It
	// stays that way whatever the port turns into. nil: nobody noted it.
	Exact *bool
	// seen is since when a switch has had it there by the runs that are kept, without having been away for long. Nobody stores that.
	seen time.Time
	// wasCurrent and wasLast are what's stored of Current and Last. The other two go by the runs as well.
	wasCurrent bool
	wasLast    time.Time
}

func (l located) exact() bool { return l.Exact != nil && *l.Exact }

// endedLocation is a location that's over.
type endedLocation struct {
	located
	// reason is "" if it never was a location of its own: the same one is known better now.
	reason string
	at     time.Time
}

// move is what happened to one MAC address.
type move struct {
	mac identity.MAC
	// was are its locations until now, by the names that their ports have now.
	was, now []located
	ended    []endedLocation
	// news says that a switch had news about the address itself.
	news bool
	// passing are places where it was, and that only turn out now to have been ports where it was plugged in. left are its moves
	// away from those that had happened before.
	passing []topology.Location
	left    []topology.Change
	// differs says that what the search index shows of it has changed.
	differs bool
	// flipped are the places where a switch has it again, or hasn't any more, with when it had it there last before that.
	flipped []topology.Location
	// settled says that it's known differently now whether it's plugged in there, or only somewhere behind.
	settled bool
	// changes is what of it is worth an event, and runs is where any switch has had it.
	changes []topology.Change
	runs    []topology.Run
	// found are the places among now that it was behind already, and is only now known to be plugged into.
	found []topology.Place
}

// decide works out what becomes of an address's locations, given where it is by its runs.
//
// A host that's nowhere to be found is where it was, unless that turns out to be the way to
// another switch.
func decide(mac identity.MAC, stored []located, found []topology.Location, runs []topology.Run, w *topology.Wiring, now time.Time) move {
	m := move{mac: mac}
	at := func(vlan uint32, p topology.Place) (last time.Time, current bool) {
		for _, r := range runs {
			if r.VLAN == vlan && w.Place(r.Device, r.Port) == p {
				last, current = latestOf(last, r.Last), current || r.Current
			}
		}
		return last, current
	}
	for _, f := range found {
		n := located{Location: f, seen: f.Since}
		_, n.Current = at(f.VLAN, f.Place)
		m.now = append(m.now, n)
	}
	var before []topology.Location // the ones that really were its location
	for _, l := range stored {
		l.Place = w.Place(l.Device, l.Port) // the port can have become part of a LAG
		l.wasCurrent, l.wasLast = l.Current, l.Last
		last, current := at(l.VLAN, l.Place)
		l.Last = latestOf(l.Last, last) // that isn't written down while the host stays
		m.was = append(m.was, l)
		uplink := w.Role(l.Device, l.Port) == topology.Uplink
		compareBefore := l.Location
		stays, better := false, false
		for i := range found {
			n := &m.now[i]
			switch {
			case n.Place != l.Place:
			case n.VLAN == l.VLAN:
				if l.Since.Before(n.Since) {
					n.Since = l.Since // it has been there all along
				}
				if l.VLAN == 0 && l.LastKnownVLAN != 0 {
					n.LastKnownVLAN, n.LastKnownVLANAt = l.LastKnownVLAN, l.LastKnownVLANAt
				}
				stays = true
			case l.VLAN == 0:
				if l.LastKnownVLAN == 0 || n.VLAN == l.LastKnownVLAN {
					if l.Since.Before(n.Since) {
						n.Since = l.Since // it has been there all along
					}
					better = true
				} else {
					compareBefore.VLAN = l.LastKnownVLAN
					compareBefore.Last = l.LastKnownVLANAt
				}
			case n.VLAN == 0 && !uplink:
				// The host is still at the same port, only its VLAN is unknown now: store vlan=0
				// as current and remember the last confirmed VLAN apart for comparison later.
				if l.Since.Before(n.Since) {
					n.Since = l.Since
				}
				if n.LastKnownVLAN == 0 || l.Last.After(n.LastKnownVLANAt) {
					n.LastKnownVLAN, n.LastKnownVLANAt = l.VLAN, l.Last
				}
				better = true
			}
		}
		if !uplink {
			before = append(before, compareBefore)
		}
		switch {
		case stays:
		case better: // it's the same location, only whether its VLAN is known changed
			m.ended = append(m.ended, endedLocation{l, "", now})
		case uplink:
			m.ended = append(m.ended, endedLocation{l, endRewired, now})
		case len(found) > 0:
			end := l.Last
			for _, f := range found {
				if f.Since.After(end) {
					end = f.Since
					break
				}
			}
			m.ended = append(m.ended, endedLocation{l, endMoved, end})
		default:
			l.Current = current
			m.now = append(m.now, l)
		}
	}
	// Only one VLAN is remembered while the switch doesn't tell. If it was in several, the others are history now.
	for i, e := range m.ended {
		if e.reason == "" && e.VLAN != 0 && slices.ContainsFunc(m.now, func(n located) bool { return n.VLAN == 0 && n.Place == e.Place && n.LastKnownVLAN != e.VLAN }) {
			m.ended[i].reason, m.ended[i].at = endMoved, e.Last
		}
	}
	slices.SortFunc(m.now, func(a, b located) int { return cmp.Compare(a.VLAN, b.VLAN) })
	m.differs = !slices.EqualFunc(stored, m.now, func(a, b located) bool { return a.VLAN == b.VLAN && a.Place == b.Place })
	if !m.differs {
		for i, n := range m.now {
			switch {
			case n.Current && !stored[i].Current:
				m.flipped = append(m.flipped, stored[i].Location)
			case !n.Current && stored[i].Current:
				m.flipped = append(m.flipped, n.Location)
			}
		}
	}
	if len(found) > 0 {
		m.changes = topology.Changes(before, found)
	}
	return m
}

func latestOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// view is what topology.Locate sees of the wiring. It notes at which places it wants to know
// how many hosts there are.
type view struct {
	*topology.Wiring
	hosts map[topology.Place]int
	asked map[topology.Place]bool
	read  map[string]tablesRead
	leads map[topology.Place]time.Time
}

func (v view) LeadsSince(p topology.Place) time.Time { return v.leads[p] }

func (v view) Partner(device, port string) (string, bool) {
	for _, p := range v.Parts(topology.Place{Device: device, Port: port}) {
		if p.Device != device {
			return p.Device, v.read[device].forwarding.Sub(v.read[p.Device].forwarding) <= topology.Linger
		}
	}
	return "", false
}

func (v view) Hosts(p topology.Place) int {
	n, ok := v.hosts[p]
	if !ok {
		v.asked[p] = true
	}
	return n
}

// relocate works out where the hosts are that there's news about, and stores it.
func (s *switches) relocate(ctx context.Context) error {
	if err := s.addHostsBehind(ctx); err != nil {
		return err
	}
	// Most of what a switch has news about is only passing through. If it's never had an address
	// but on uplinks, it can't say anything about where that is.
	maps.DeleteFunc(s.hosts, func(m identity.MAC, _ bool) bool {
		return !s.behind[m] && len(s.on[m]) > 0 && !slices.ContainsFunc(s.on[m], func(p topology.Place) bool { return s.wiring.Role(p.Device, p.Port) != topology.Uplink })
	})
	var macs []string
	for _, m := range slices.SortedFunc(maps.Keys(s.hosts), identity.MAC.Compare) {
		macs = append(macs, m.String())
	}
	if len(macs) == 0 {
		return nil
	}
	stored, err := s.loadLocations(ctx, macs)
	if err != nil {
		return err
	}
	list, err := s.loadRuns(ctx, `r.mac = ANY($2::macaddr[])`, macs)
	if err != nil {
		return err
	}
	runs := map[identity.MAC][]topology.Run{}
	for _, r := range list {
		runs[r.MAC] = append(runs[r.MAC], r)
	}
	if err := s.leaveHidden(ctx, macs, runs); err != nil {
		return err
	}

	v := view{Wiring: s.wiring, hosts: map[topology.Place]int{}, asked: map[topology.Place]bool{}, read: s.read, leads: s.leadsAt}
	for m := range s.hosts {
		topology.Locate(runs[m], v) // only to find out what it asks for
	}
	if err := s.countHosts(ctx, v); err != nil {
		return err
	}
	now := s.evidence.batch.Now
	inventoryID := map[string]string{}
	for _, d := range s.net.devices {
		inventoryID[d.ID] = d.Device
	}
	for _, m := range slices.SortedFunc(maps.Keys(s.hosts), identity.MAC.Compare) {
		was := stored[m]
		if s.owner(m) != "" {
			// The switches' own addresses tell how they're wired, and have no location.
			if len(was) > 0 {
				over := move{mac: m, was: was, differs: true}
				for _, l := range was {
					over.ended = append(over.ended, endedLocation{l, endInfrastructure, now})
				}
				s.moves = append(s.moves, over)
			}
			continue
		}
		found, _ := topology.Locate(runs[m], v)
		found = slices.DeleteFunc(found, func(l topology.Location) bool { return inventoryID[l.Device] == "" })
		x := decide(m, was, found, runs[m], s.wiring, now)
		x.news, x.runs = s.hosts[m], runs[m]
		for i := range x.now {
			if id := inventoryID[x.now[i].Device]; id != "" {
				x.now[i].Switch = id
			}
		}
		if err := s.settleExact(ctx, &x); err != nil {
			return err
		}
		x.settled = slices.ContainsFunc(x.now, func(n located) bool {
			o := knownAt(was, n.Location)
			return o != nil && (o.Exact == nil || *o.Exact) != n.exact()
		})
		if len(x.was)+len(x.now) > 0 {
			s.moves = append(s.moves, x)
		}
	}
	return s.storeLocations(ctx)
}

// isExact says whether a host that gets to a place now is plugged in there, as far as anybody can tell. Behind an uplink, a
// switch or a crowd, only whoever announces itself on the port is.
func (s *switches) isExact(ctx context.Context, mac identity.MAC, p topology.Place) (bool, error) {
	switch {
	case s.wiring.Role(p.Device, p.Port) == topology.Uplink:
		return false, nil
	case s.ordinary(p):
		return true, nil
	}
	themselves, err := s.announcers(ctx, p)
	return themselves[mac], err
}

// ordinary says that hosts are plugged into a port, and nothing speaks against it.
func (s *switches) ordinary(p topology.Place) bool {
	return s.wiring.Role(p.Device, p.Port) != topology.Uplink && !s.wiring.LeadsOn(p.Device, p.Port) && !s.maybe[p]
}

// settleExact notes about each place of an address whether it's plugged in there. That's decided once, when it gets there. If it
// was only known to be somewhere behind the port, two things begin a new stay: it was open whether there's something in between,
// and now it's clear that there isn't; or it had left, and got to the port again. Both are news.
func (s *switches) settleExact(ctx context.Context, m *move) error {
	for i := range m.was {
		if l := &m.was[i]; l.Exact == nil {
			is, err := s.isExact(ctx, m.mac, l.Place)
			if err != nil {
				return err
			}
			l.Exact = &is
		}
	}
	for i := range m.ended {
		e := &m.ended[i]
		if l := knownAt(m.was, e.Location); l != nil {
			e.Exact = l.Exact
		}
		// It was there in the one reading that left it open, and has gone somewhere else since.
		if at, ok := s.passed[e.Place]; ok && !e.exact() && s.ordinary(e.Place) {
			if since, was := s.wasThere(*m, e.Location, at); was {
				yes := true
				e.Exact, e.Since = &yes, since
				if l := knownAt(m.was, e.Location); l != nil {
					l.Exact = &yes
				}
				m.found, m.passing = append(m.found, e.Place), append(m.passing, e.Location)
			}
		}
	}
	for i := range m.now {
		n := &m.now[i]
		is, err := s.isExact(ctx, m.mac, n.Place)
		if err != nil {
			return err
		}
		if old := knownAt(m.was, n.Location); old != nil {
			switch {
			case old.exact() && s.wiring.Role(n.Device, n.Port) != topology.Uplink:
				// A shared crowd can be known only after its second half
				// arrives. Keep earlier stays exact, and the announcer itself.
				if since, ok := s.sharedSince[n.Place]; !ok || old.Since.Before(since) {
					is = true
				}
			case is && s.ordinary(n.Place):
				var since time.Time
				if since, is = s.newStay(*m, *n, *old); is {
					if since.After(old.Since) { // or it's the same stay, and only known better now
						m.endStay(*old, since)
					}
					n.Since = since
					m.found = append(m.found, n.Place)
				}
			case !n.Current || !m.news: // whoever announces itself there has to be there
				is = false
			}
		} else if is && !n.Current {
			// It has gone, and its location ended before that, as when the switch was out of service. What the port is now says
			// nothing about then.
			if is, err = s.wasExact(ctx, m.mac, *n); err != nil {
				return err
			}
		}
		n.Exact = &is
	}
	return s.settlePassed(ctx, m)
}

// settlePassed is for somebody who was on a port in the reading that left it open what's in between, and was somewhere else
// before it became clear that nothing is: the switch there had been read first. They were plugged in on that port, and have moved.
// The history keeps what was known when they left. Nobody may change that.
func (s *switches) settlePassed(ctx context.Context, m *move) error {
	for p, at := range s.passed {
		here := func(l located) bool { return l.Place == p }
		if !s.ordinary(p) || slices.ContainsFunc(m.was, here) || slices.ContainsFunc(m.now, here) ||
			!slices.ContainsFunc(m.runs, func(r topology.Run) bool { return s.wiring.Place(r.Device, r.Port) == p }) {
			continue
		}
		from := topology.Location{Place: p}
		err := s.QueryRow(ctx, `SELECT vlan, since, last_seen FROM location_history WHERE org_id = $1 AND mac = $2::text::macaddr AND infrastructure_device_id = $3 AND port = $4
			AND NOT exact AND since <= $6 AND last_seen >= $5 ORDER BY ended_at DESC LIMIT 1`, s.org, m.mac.String(), p.Device, p.Port, at.from, at.until).Scan(&from.VLAN, &from.Since, &from.Last)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		} else if err != nil {
			return fmt.Errorf("ingest: finding out where a host was: %w", err)
		}
		from.Since, from.Last = from.Since.UTC(), from.Last.UTC()
		m.found, m.passing = append(m.found, p), append(m.passing, from)
		if n := slices.IndexFunc(m.now, func(l located) bool { return l.exact() && l.Since.After(from.Since) }); n >= 0 {
			m.left = append(m.left, topology.Change{From: from, To: m.now[n].Location, Moved: true})
		}
	}
	return nil
}

// wasExact says whether a host was plugged in at a place that it has left, by the history. If that has nothing, it was.
func (s *switches) wasExact(ctx context.Context, mac identity.MAC, l located) (bool, error) {
	var exact bool
	err := s.QueryRow(ctx, `SELECT coalesce((SELECT exact FROM location_history WHERE org_id = $1 AND mac = $2::text::macaddr AND infrastructure_device_id = $3 AND port = $4 AND last_seen >= $5
		ORDER BY ended_at DESC LIMIT 1), true)`, s.org, mac.String(), l.Device, l.Port, l.Since).Scan(&exact)
	if err != nil {
		return false, fmt.Errorf("ingest: finding out where a host was: %w", err)
	}
	return exact, nil
}

// knownAt finds what was known of a place: in the same VLAN, or else in another one, where it's plugged in all the same.
func knownAt(was []located, at topology.Location) *located {
	var other *located
	for i := range was {
		switch l := &was[i]; {
		case l.Place != at.Place:
		case l.VLAN == at.VLAN:
			return l
		case other == nil || l.exact():
			other = l
		}
	}
	return other
}

// newStay says whether somebody who was only somewhere behind a port is plugged in there now, and since when.
func (s *switches) newStay(m move, n, old located) (since time.Time, is bool) {
	if !m.news {
		return time.Time{}, false
	}
	if at, ok := s.passed[n.Place]; ok {
		if since, was := s.wasThere(m, n.Location, at); was {
			return since, true
		}
	}
	if !n.Current {
		return time.Time{}, false
	}
	// A host that was away for more than Linger since its last stored sighting has started a new stay.
	gone := !old.wasCurrent && n.seen.Sub(old.wasLast) > topology.Linger
	return n.seen, s.resolved[n.Place] || gone
}

// wasThere says whether a switch had an address at a place and VLAN in a round of reading, and since when.
func (s *switches) wasThere(m move, l topology.Location, at span) (since time.Time, was bool) {
	for _, r := range m.runs {
		if s.wiring.Place(r.Device, r.Port) == l.Place && r.VLAN == l.VLAN && !r.Last.Before(at.from) && !r.First.After(at.until) && (!was || r.First.Before(since)) {
			since, was = r.First, true
		}
	}
	if was {
		since = latestOf(since, at.from)
	}
	return since, was
}

// endStay puts what was known of a place into the history, up to when somebody got there anew.
func (m *move) endStay(old located, at time.Time) {
	at = latestOf(at, old.Since)
	for i, e := range m.ended {
		if e.Place == old.Place && e.VLAN == old.VLAN {
			if e.reason == "" {
				m.ended[i].reason, m.ended[i].at = endRewired, at
			}
			return
		}
	}
	if old.Last.After(at) {
		old.Last = at
	}
	m.ended = append(m.ended, endedLocation{old, endRewired, at})
}

// leaveHidden takes away the runs of devices that are hidden, unless a switch has them right now. A visitor is hidden
// after a day, and its runs stay for runsKept. Until then, they'd bring back the location that has just ended with
// every look, and each time it would go into the history once more.
func (s *switches) leaveHidden(ctx context.Context, macs []string, runs map[identity.MAC][]topology.Run) error {
	rows, _ := s.Query(ctx, `SELECT x.mac FROM unnest($2::text[]::macaddr[]) AS x (mac) WHERE `+isHidden("x.mac"), s.org, macs)
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error {
		if m := macOf(mac); !slices.ContainsFunc(runs[m], func(r topology.Run) bool { return r.Current }) {
			delete(runs, m)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding out who's hidden: %w", err)
	}
	return nil
}

// addHostsBehind adds the hosts at the ports that have become something else.
func (s *switches) addHostsBehind(ctx context.Context) error {
	if len(s.ports) == 0 {
		return nil
	}
	devices, ports := columnsOf(s.ports)
	rows, _ := s.Query(ctx, `WITH p AS (SELECT * FROM unnest($2::text[], $3::text[]) AS p (device, port))
		SELECT r.mac FROM p JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = p.port
		UNION SELECT l.mac FROM p JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = p.device AND l.port = p.port`, s.org, devices, ports)
	if err := s.addHosts(rows); err != nil {
		return err
	}
	if len(s.resolved) == 0 {
		return nil
	}
	// Nobody has been told of those who are on these now: it wasn't known that they're plugged in there. The same goes for whoever
	// was there in the one reading that left it open.
	devices, ports = columnsOf(s.resolved)
	placed := make([]bool, len(ports))
	for i := range ports {
		placed[i] = s.placed[topology.Place{Device: devices[i], Port: ports[i]}]
	}
	rows, _ = s.Query(ctx, `SELECT DISTINCT r.mac FROM unnest($2::text[], $3::text[], $4::boolean[]) AS p (device, port, placed)
		JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = p.device AND (i.name = p.port OR i.lag = p.port)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = i.name AND (r.last_at IS NULL OR p.placed)`, s.org, devices, ports, placed)
	note := func(rows pgx.Rows) error {
		var mac net.HardwareAddr
		if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error { m := macOf(mac); s.behind[m], s.hosts[m] = true, true; return nil }); err != nil {
			return fmt.Errorf("ingest: finding out who's on the ports: %w", err)
		}
		return nil
	}
	if err := note(rows); err != nil || len(s.passed) == 0 {
		return err
	}
	var from, until []time.Time
	devices, ports = nil, nil
	for p, at := range s.passed {
		devices, ports, from, until = append(devices, p.Device), append(ports, p.Port), append(from, at.from), append(until, at.until)
	}
	rows, _ = s.Query(ctx, `SELECT DISTINCT r.mac FROM unnest($2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[]) AS p (device, port, began, ended)
		JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = p.device AND (i.name = p.port OR i.lag = p.port)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = i.name AND r.first_at <= p.ended AND (r.last_at IS NULL OR r.last_at >= p.began)`,
		s.org, devices, ports, from, until)
	return note(rows)
}

// addHosts adds addresses that only the wiring has news about.
func (s *switches) addHosts(rows pgx.Rows) error {
	var mac net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&mac}, func() error {
		m := macOf(mac)
		if s.behind[m] = true; !s.hosts[m] {
			s.hosts[m] = false
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: finding the hosts to look for: %w", err)
	}
	return nil
}

func columnsOf(places map[topology.Place]bool) (devices, ports []string) {
	for p := range places {
		devices, ports = append(devices, p.Device), append(ports, p.Port)
	}
	return devices, ports
}

// countHosts finds out how many hosts are at the places that a view was asked about.
func (s *switches) countHosts(ctx context.Context, v view) error {
	if len(v.asked) == 0 {
		return nil
	}
	places := slices.Collect(maps.Keys(v.asked))
	at := map[topology.Place]int32{}
	for i, p := range places {
		at[p] = int32(i) //nolint:gosec // there aren't that many ports
		v.hosts[p] = 0
	}
	// Every port that's part of one of the places counts: the members of LAGs, and both sides of
	// one that two switches share.
	var devices, ports []string
	var numbers []int32
	for _, p := range s.wiring.Ports() {
		if n, ok := at[s.wiring.Place(p.Device, p.Port)]; ok {
			devices, ports, numbers = append(devices, p.Device), append(ports, p.Port), append(numbers, n)
		}
	}
	rows, _ := s.Query(ctx, `SELECT p.n, count(DISTINCT r.mac) FROM unnest($2::text[], $3::text[], $4::integer[]) AS p (device, port, n)
		JOIN forwarding_runs r ON r.org_id = $1 AND r.infrastructure_device_id = p.device AND r.port = p.port AND r.last_at IS NULL
		WHERE NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.mac = r.mac AND NOT `+notItsOwn+`)
		GROUP BY p.n`, s.org, devices, ports, numbers)
	var n int32
	var count int
	if _, err := pgx.ForEachRow(rows, []any{&n, &count}, func() error { v.hosts[places[n]] = count; return nil }); err != nil {
		return fmt.Errorf("ingest: counting the hosts on ports: %w", err)
	}
	return nil
}

func (s *switches) loadLocations(ctx context.Context, macs []string) (map[identity.MAC][]located, error) {
	rows, _ := s.Query(ctx, `SELECT mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at, exact FROM locations
		WHERE org_id = $1 AND mac = ANY($2::macaddr[]) ORDER BY mac, vlan FOR UPDATE`, s.org, macs)
	out := map[identity.MAC][]located{}
	var mac net.HardwareAddr
	var l located
	var lastKnown *uint32
	var lastKnownAt *time.Time
	var exact *bool
	if _, err := pgx.ForEachRow(rows, []any{&mac, &l.VLAN, &l.Device, &l.Switch, &l.Port, &l.Since, &l.Last, &l.Current, &lastKnown, &lastKnownAt, &exact}, func() error {
		x := l
		x.Exact, exact = exact, nil
		x.Since, x.Last = l.Since.UTC(), l.Last.UTC()
		x.LastKnownVLAN, x.LastKnownVLANAt = 0, time.Time{}
		if lastKnown != nil && lastKnownAt != nil {
			x.LastKnownVLAN, x.LastKnownVLANAt = *lastKnown, lastKnownAt.UTC()
		}
		out[macOf(mac)] = append(out[macOf(mac)], x)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: loading locations: %w", err)
	}
	return out, nil
}

// locationRow is a row of locations or of location_history.
type locationRow struct {
	MAC             string     `json:"mac"`
	VLAN            uint32     `json:"vlan"`
	Device          string     `json:"infrastructure_device_id"`
	Switch          string     `json:"switch_device_id"`
	Port            string     `json:"port"`
	Since           time.Time  `json:"since"`
	Last            time.Time  `json:"last_seen"`
	Current         bool       `json:"current"`
	LastKnownVLAN   *uint32    `json:"last_known_vlan,omitempty"`
	LastKnownVLANAt *time.Time `json:"last_known_vlan_at,omitempty"`
	Exact           *bool      `json:"exact,omitempty"`
	Ended           *time.Time `json:"ended_at,omitempty"`
	Reason          string     `json:"end_reason,omitempty"`
}

func (l located) row(m identity.MAC) locationRow {
	r := locationRow{
		MAC: m.String(), VLAN: l.VLAN, Device: l.Device, Switch: l.Switch, Port: l.Port,
		Since: l.Since, Last: l.Last, Current: l.Current, Exact: l.Exact,
	}
	if l.VLAN == 0 && l.LastKnownVLAN != 0 && !l.LastKnownVLANAt.IsZero() {
		v, at := l.LastKnownVLAN, l.LastKnownVLANAt
		r.LastKnownVLAN, r.LastKnownVLANAt = &v, &at
	}
	return r
}

// storeLocations writes what has changed about the locations.
func (s *switches) storeLocations(ctx context.Context) error {
	gone, put, history := []locationRow{}, []locationRow{}, []locationRow{}
	for _, m := range s.moves {
		for _, e := range m.ended {
			r := e.row(m.mac)
			at := latestOf(e.at, e.Last)
			r.Ended, r.Reason = &at, e.reason
			if gone = append(gone, r); e.reason != "" {
				if e.VLAN == 0 && e.LastKnownVLAN != 0 && !e.LastKnownVLANAt.IsZero() {
					knownAt := e.LastKnownVLANAt
					known := r
					known.VLAN = e.LastKnownVLAN
					known.Last = knownAt
					known.Ended = &knownAt
					known.LastKnownVLAN, known.LastKnownVLANAt = nil, nil
					history = append(history, known)
					if at.Sub(knownAt) >= time.Minute {
						unk := r
						unk.Since = knownAt
						unk.Last = latestOf(e.Last, knownAt)
						unk.Ended = &at
						unk.LastKnownVLAN, unk.LastKnownVLANAt = nil, nil
						history = append(history, unk)
					}
				} else {
					history = append(history, r)
				}
			}
		}
		for _, n := range m.now {
			put = append(put, n.row(m.mac))
		}
	}
	for _, q := range []struct {
		sql  string
		rows []locationRow
	}{
		{`DELETE FROM locations l USING jsonb_populate_recordset(NULL::locations, $2) x WHERE l.org_id = $1 AND l.mac = x.mac AND l.vlan = x.vlan`, gone},
		{`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact)
			SELECT $1::text, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact
			FROM jsonb_populate_recordset(NULL::location_history, $2) ON CONFLICT DO NOTHING`, history},
		{`INSERT INTO locations AS l (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at, exact)
			SELECT $1::text, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at, exact FROM jsonb_populate_recordset(NULL::locations, $2)
			ON CONFLICT (org_id, mac, vlan) DO UPDATE SET infrastructure_device_id = EXCLUDED.infrastructure_device_id, switch_device_id = EXCLUDED.switch_device_id,
				port = EXCLUDED.port, since = EXCLUDED.since, last_seen = EXCLUDED.last_seen, current = EXCLUDED.current,
				last_known_vlan = EXCLUDED.last_known_vlan, last_known_vlan_at = EXCLUDED.last_known_vlan_at, exact = EXCLUDED.exact
			WHERE (l.infrastructure_device_id, l.port, l.since, l.current, l.last_known_vlan, l.last_known_vlan_at, l.exact) IS DISTINCT FROM (EXCLUDED.infrastructure_device_id, EXCLUDED.port, EXCLUDED.since, EXCLUDED.current, EXCLUDED.last_known_vlan, EXCLUDED.last_known_vlan_at, EXCLUDED.exact)
				OR NOT EXCLUDED.current AND l.last_seen <> EXCLUDED.last_seen`, put},
	} {
		if len(q.rows) == 0 {
			continue
		}
		doc, err := json.Marshal(q.rows)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if _, err := s.Exec(ctx, q.sql, s.org, doc); err != nil {
			return fmt.Errorf("ingest: storing locations: %w", err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- who it's about

// announce says which devices moved, now that it's known whose the addresses are. The search
// index hears of every device whose location, or whose neighbors on the port, look different.
func (s *switches) announce(ctx context.Context) error {
	if err := s.touchWireless(ctx); err != nil {
		return err
	}
	var macs, spaces []string
	for _, m := range s.moves {
		if m.differs || len(m.found) > 0 {
			space := ""
			for _, l := range slices.Concat(m.now, m.was) {
				if i := slices.IndexFunc(s.net.devices, func(d deviceRow) bool { return d.ID == l.Device }); i >= 0 && space == "" {
					space = s.net.devices[i].Space
				}
			}
			macs, spaces = append(macs, m.mac.String()), append(spaces, space)
		}
	}
	owners := map[identity.MAC]string{}
	if len(macs) > 0 {
		rows, _ := s.Query(ctx, `SELECT DISTINCT ON (k.mac) k.mac, m.device_id FROM unnest($2::macaddr[], $3::text[]) AS k (mac, space)
			JOIN device_macs m ON m.org_id = $1 AND m.mac = k.mac AND m.address_space_id IN ('', k.space)
			ORDER BY k.mac, m.address_space_id DESC`, s.org, macs, spaces)
		var mac net.HardwareAddr
		var device string
		if _, err := pgx.ForEachRow(rows, []any{&mac, &device}, func() error { owners[macOf(mac)] = device; return nil }); err != nil {
			return fmt.Errorf("ingest: finding out who moved: %w", err)
		}
	}
	last, err := s.lastExact(ctx, owners)
	if err != nil {
		return err
	}
	var newcomers []newcomer
	// A device can have several addresses on a port, and when it moves, all of them do.
	type told struct {
		device   string
		from, to topology.Place
	}
	moved := map[told]bool{}
	for _, m := range s.moves {
		device := owners[m.mac]
		if device == "" || !m.differs && len(m.found) == 0 {
			continue
		}
		if m.differs {
			s.Touch(identity.DeviceID(device))
		}
		if !m.news {
			continue
		}
		changes, arrived, err := s.whatHappened(ctx, device, m, last[m.mac])
		if err != nil {
			return err
		}
		for _, c := range changes {
			move := told{device, c.From.Place, c.To.Place}
			c.Moved = c.Moved && !moved[move]
			moved[move] = moved[move] || c.Moved
			if err := s.announceChange(ctx, device, m, c); err != nil {
				return err
			}
		}
		for _, n := range arrived {
			if !slices.ContainsFunc(newcomers, func(a newcomer) bool { return a.device == device && a.to.Place == n.to.Place }) {
				newcomers = append(newcomers, n)
			}
		}
	}
	if err := s.announceNewcomers(ctx, newcomers); err != nil {
		return err
	}
	if err := s.touchFlipped(ctx); err != nil {
		return err
	}
	return s.touchRelabeled(ctx)
}

// touchFlipped has the devices indexed again for which it has changed whether they're connected to their port right now, see
// inventory.SeenSinceUp: those that a switch has there for the first time since its link came up, and those that it hasn't had
// there since. Many others come and go with every reading, because they say something so rarely. For them, nothing changes.
// The same goes for those of which it's known differently now whether they're plugged in there at all.
func (s *switches) touchFlipped(ctx context.Context) error {
	var macs, devices, ports, settled []string
	var last []time.Time
	for _, m := range s.moves {
		if m.settled {
			settled = append(settled, m.mac.String())
		}
		for _, l := range m.flipped {
			macs, devices, ports, last = append(macs, m.mac.String()), append(devices, l.Device), append(ports, l.Port), append(last, l.Last)
		}
	}
	if len(macs) > 0 {
		rows, _ := s.Query(ctx, `
			WITH f AS (SELECT $1::text AS org_id, * FROM unnest($2::macaddr[], $3::text[], $4::text[], $5::timestamptz[]) AS f (mac, infrastructure_device_id, port, last)),
			at AS MATERIALIZED (SELECT p.*, r.up_by FROM (SELECT DISTINCT org_id, infrastructure_device_id, port FROM f) p CROSS JOIN LATERAL (`+inventory.PortRuns("p")+`) r)
			SELECT DISTINCT m.device_id FROM f JOIN at USING (org_id, infrastructure_device_id, port) JOIN device_macs m ON m.org_id = $1 AND m.mac = f.mac
			WHERE f.last < at.up_by`, s.org, macs, devices, ports, last)
		if err := s.touchAll(rows); err != nil {
			return err
		}
	}
	if len(settled) > 0 {
		rows, _ := s.Query(ctx, `SELECT DISTINCT device_id FROM device_macs WHERE org_id = $1 AND mac = ANY ($2::macaddr[])`, s.org, settled)
		if err := s.touchAll(rows); err != nil {
			return err
		}
	}
	if len(s.relinked) == 0 {
		return nil
	}
	// The link has come up again, so whoever was only there before that may be unplugged now.
	devices, ports = nil, nil
	var from, until []time.Time
	for _, r := range s.relinked {
		at := s.wiring.Place(r.Device, r.Port)
		devices, ports, from, until = append(devices, at.Device), append(ports, at.Port), append(from, r.was), append(until, r.is)
	}
	rows, _ := s.Query(ctx, `SELECT DISTINCT m.device_id FROM unnest($2::text[], $3::text[], $4::timestamptz[], $5::timestamptz[]) AS r (device, port, was, now)
		JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = r.device AND l.port = r.port AND NOT l.current
			AND l.last_seen >= least(r.was, r.now) AND l.last_seen < greatest(r.was, r.now)
		JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac`, s.org, devices, ports, from, until)
	return s.touchAll(rows)
}

// placeOf is a place of a host for an event, with whether it's only somewhere behind it. list is where that's noted.
func (s *switches) placeOf(list []located, l topology.Location) *eventsv1.Location {
	out := s.place(l)
	out.SomewhereBehind = slices.ContainsFunc(list, func(o located) bool { return o.Place == l.Place && !o.exact() })
	return out
}

// lastExact finds the last port that each address was plugged into and has left, for those that weren't at one just now. If
// that port turned out to lead to another switch, it's only known better now where it was, and nobody has moved.
func (s *switches) lastExact(ctx context.Context, owners map[identity.MAC]string) (map[identity.MAC]topology.Location, error) {
	var macs []string
	for _, m := range s.moves {
		if m.news && owners[m.mac] != "" && len(m.now) > 0 && !slices.ContainsFunc(m.was, located.exact) {
			macs = append(macs, m.mac.String())
		}
	}
	out := map[identity.MAC]topology.Location{}
	if len(macs) == 0 {
		return out, nil
	}
	rows, _ := s.Query(ctx, `SELECT * FROM (SELECT DISTINCT ON (h.mac) h.mac, h.vlan, h.infrastructure_device_id, h.port, h.since, h.last_seen, h.end_reason
			FROM location_history h LEFT JOIN infrastructure_interfaces i ON i.org_id = h.org_id AND i.infrastructure_device_id = h.infrastructure_device_id AND i.name = h.port
			WHERE h.org_id = $1 AND h.mac = ANY ($2::macaddr[]) AND h.end_reason IN ('moved', 'rewired')
				-- Before anybody noted it, it goes by what the port is now.
				AND coalesce(h.exact, coalesce(i.role = 'edge' AND NOT coalesce(i.leads_on, false), false))
			ORDER BY h.mac, h.ended_at DESC, h.vlan) x WHERE end_reason = 'moved'`, s.org, macs)
	var mac net.HardwareAddr
	var l topology.Location
	var reason string
	if _, err := pgx.ForEachRow(rows, []any{&mac, &l.VLAN, &l.Device, &l.Port, &l.Since, &l.Last, &reason}, func() error {
		x := l
		x.Since, x.Last = l.Since.UTC(), l.Last.UTC()
		out[macOf(mac)] = x
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: finding out where devices were before: %w", err)
	}
	return out, nil
}

// whatHappened is what of a move people hear about: that a device went from one port where it was plugged in to another,
// and that it's on a port where it wasn't. last is where it was plugged in before, if it wasn't anywhere just now.
func (s *switches) whatHappened(ctx context.Context, device string, m move, last topology.Location) (changes []topology.Change, arrived []newcomer, err error) {
	at := func(list []located, p topology.Place) bool {
		return slices.ContainsFunc(list, func(l located) bool { return l.Place == p && l.exact() })
	}
	was := slices.ContainsFunc(m.was, located.exact)
	var exact []topology.Location // where it's plugged in now
	for _, l := range m.now {
		if l.exact() {
			exact = append(exact, l.Location)
		}
	}
	for _, c := range m.changes {
		if c.Moved = c.Moved && at(m.was, c.From.Place) && at(m.now, c.To.Place); c.Moved || c.VLANChanged {
			changes = append(changes, c)
		}
	}
	// What seemed to be its port turned out to lead to a switch, so it's only known better now where it is.
	better := slices.ContainsFunc(m.was, func(l located) bool { return s.wiring.Role(l.Device, l.Port) == topology.Uplink })
	along := slices.ContainsFunc(m.was, func(l located) bool { return s.onlyRecognized(l.Place) })
	before := !was && last.Device != ""
	if before && !along && len(exact) > 0 && !slices.ContainsFunc(exact, func(l topology.Location) bool { return l.Place == last.Place }) && exact[0].Since.After(last.Since) {
		changes = append(changes, topology.Change{From: last, To: exact[0], Moved: true})
	}
	for _, l := range exact {
		if slices.ContainsFunc(m.was, func(o located) bool { return o.Place == l.Place }) && !slices.Contains(m.found, l.Place) {
			continue
		}
		allAlong := along
		if !along && !before && (!was || better) {
			if allAlong, err = s.wasBehind(ctx, m, l); err != nil {
				return nil, nil, err
			}
		}
		arrived = append(arrived, newcomer{device, l, allAlong})
	}
	for _, l := range m.passing {
		arrived = append(arrived, newcomer{device, l, false})
	}
	return append(changes, m.left...), arrived, nil
}

// wasBehind says whether some switch had an address behind another one already when that one was first read, and still did
// when it was found there. If that one had it on another port before, it saw it come, and it wasn't there all along.
func (s *switches) wasBehind(ctx context.Context, m move, at topology.Location) (bool, error) {
	p, err := s.device(ctx, at.Device)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(m.runs, func(r topology.Run) bool {
		return r.Device == at.Device && s.wiring.Place(r.Device, r.Port) != at.Place && r.First.Before(at.Since)
	}) {
		return false, nil
	}
	return slices.ContainsFunc(m.runs, func(r topology.Run) bool {
		away := s.wiring.Role(r.Device, r.Port) == topology.Uplink || s.wiring.LeadsOn(r.Device, r.Port)
		return r.Device != at.Device && away && p.baseline(r.First) && at.Since.Sub(r.Last) <= topology.Linger
	}), nil
}

// sawLeaving is for how long it's still news that a device had gone from a port, when somebody finds out where to.
const sawLeaving = 24 * time.Hour

// sawItLeave says whether a switch that had been read for a while had a host on one port and then on another, and when.
func (s *switches) sawItLeave(ctx context.Context, m move, from topology.Location) (at time.Time, seen bool, err error) {
	for _, r := range m.runs {
		if r.Device == from.Device && s.wiring.Place(r.Device, r.Port) != from.Place && r.First.After(from.Last) && (at.IsZero() || r.First.Before(at)) {
			at = r.First
		}
	}
	if at.IsZero() || s.evidence.batch.Now.Sub(at) > sawLeaving {
		return time.Time{}, false, nil
	}
	first, err := s.known(ctx, topology.Location{Place: from.Place, Since: from.Last})
	return at, !first, err
}

func (s *switches) place(l topology.Location) *eventsv1.Location {
	out := &eventsv1.Location{Port: l.Port}
	for _, d := range s.net.devices {
		if d.ID == l.Device {
			out.SwitchDeviceId = d.Device
		}
	}
	if l.VLAN != 0 {
		out.Vlan = proto.Uint32(l.VLAN)
	}
	return out
}

// known reports whether a host was at a place when the switch there was first read.
func (s *switches) known(ctx context.Context, l topology.Location) (bool, error) {
	p, err := s.device(ctx, l.Device)
	return p != nil && p.baseline(l.Since), err
}

func (s *switches) announceChange(ctx context.Context, device string, m move, c topology.Change) error {
	if s.place(c.From).SwitchDeviceId == "" || s.place(c.To).SwitchDeviceId == "" {
		return nil // the switch has been taken away
	}
	baseline, err := s.known(ctx, c.To)
	if err != nil {
		return err
	}
	at := c.To.Since
	if baseline {
		// That the other switch is only read now doesn't matter if somebody saw it leave.
		if left, seen, err := s.sawItLeave(ctx, m, c.From); err != nil {
			return err
		} else if seen {
			baseline, at = false, left
		}
	}
	event := func() *eventsv1.Event {
		return &eventsv1.Event{OccurredAt: timestamppb.New(at), Baseline: baseline, DeviceId: &device}
	}
	if c.Moved {
		roamed, err := s.betweenAccessPoints(ctx, c.From.Place, c.To.Place)
		if err != nil {
			return err
		}
		ev := event()
		ev.Detail = &eventsv1.Event_DeviceMoved{DeviceMoved: &eventsv1.DeviceMoved{
			From: s.place(c.From), To: s.place(c.To), Roamed: roamed,
		}}
		s.Event(ev)
	}
	if c.VLANChanged {
		ev := event()
		changed := &eventsv1.DeviceVlanChanged{From: s.placeOf(m.was, c.From), To: s.placeOf(m.now, c.To)}
		ev.Detail = &eventsv1.Event_DeviceVlanChanged{DeviceVlanChanged: changed}
		s.Event(ev)
	}
	return nil
}

// betweenAccessPoints reports whether there's an access point at both places.
func (s *switches) betweenAccessPoints(ctx context.Context, from, to topology.Place) (bool, error) {
	for _, p := range []topology.Place{from, to} {
		is, asked := s.wireless[p]
		if !asked {
			if err := s.QueryRow(ctx, `SELECT coalesce(is_access_point($1, $2), false) OR EXISTS (SELECT 1 FROM announced_on_port($1, $2, $3, NULL) WHERE access_point)`,
				s.org, p.Device, p.Port).Scan(&is); err != nil {
				return false, fmt.Errorf("ingest: finding out where the access points are: %w", err)
			}
			s.wireless[p] = is
		}
		if !is {
			return false, nil
		}
	}
	return true, nil
}

// newcomer is a device on a port where its MAC wasn't until now.
type newcomer struct {
	device string
	to     topology.Location
	// allAlong says that it was somewhere behind another port when the switch was first read. Only now does anybody know
	// at which port.
	allAlong bool
}

// announceNewcomers says which devices are on a port that they've never been on before, with any
// of their addresses.
func (s *switches) announceNewcomers(ctx context.Context, list []newcomer) error {
	if len(list) == 0 {
		return nil
	}
	var numbers []int32
	var owners, devices, ports []string
	var times []time.Time
	for i, a := range list {
		numbers, owners = append(numbers, int32(i)), append(owners, a.device) //nolint:gosec // a batch is small
		devices, ports, times = append(devices, a.to.Device), append(ports, a.to.Port), append(times, a.to.Since)
	}
	rows, _ := s.Query(ctx, `SELECT k.n FROM unnest($2::integer[], $3::text[], $4::text[], $5::text[], $6::timestamptz[]) AS k (n, owner, device, port, since)
		WHERE EXISTS (SELECT 1 FROM device_macs m
			JOIN location_history h ON h.org_id = $1 AND h.infrastructure_device_id = ANY (`+inventory.SameSwitch("k.device")+`) AND h.port = k.port AND h.mac = m.mac AND h.since < k.since AND h.exact IS DISTINCT FROM false
			WHERE m.org_id = $1 AND m.device_id = k.owner)
		OR EXISTS (SELECT 1 FROM device_macs m
			JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = k.device AND l.port = k.port AND l.mac = m.mac AND l.since < k.since AND l.exact IS DISTINCT FROM false
			WHERE m.org_id = $1 AND m.device_id = k.owner)`,
		s.org, numbers, owners, devices, ports, times)
	before, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil {
		return fmt.Errorf("ingest: finding out who's new on a port: %w", err)
	}
	for i, a := range list {
		if slices.Contains(before, int32(i)) { //nolint:gosec // a batch is small
			continue
		}
		baseline, err := s.known(ctx, a.to)
		if err != nil {
			return err
		}
		baseline = baseline || a.allAlong
		s.Event(&eventsv1.Event{
			OccurredAt: timestamppb.New(a.to.Since), Baseline: baseline, DeviceId: &a.device,
			Detail: &eventsv1.Event_DeviceNewOnPort{DeviceNewOnPort: &eventsv1.DeviceNewOnPort{Location: s.place(a.to)}},
		})
	}
	return nil
}

// touchWireless has those indexed again that a switch doesn't have any more where they were, or has again, if they may be on a Wi-Fi:
// the search only says that of one that's there. There's nothing else in the index about it.
func (s *switches) touchWireless(ctx context.Context) error {
	var macs []string
	for _, m := range s.moves {
		if !m.differs && slices.ContainsFunc(m.now, func(n located) bool {
			return slices.ContainsFunc(m.was, func(l located) bool { return l.VLAN == n.VLAN && l.Place == n.Place && l.wasCurrent != n.Current })
		}) {
			macs = append(macs, m.mac.String())
		}
	}
	if len(macs) == 0 {
		return nil
	}
	rows, _ := s.Query(ctx, `SELECT DISTINCT m.device_id FROM unnest($2::macaddr[]) k (mac) JOIN device_macs m ON m.org_id = $1 AND m.mac = k.mac
		WHERE EXISTS (SELECT 1 FROM signin_wifi w WHERE w.org_id = $1 AND w.mac = k.mac)
			OR EXISTS (SELECT 1 FROM locations l JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id
				JOIN wifi_told t ON t.org_id = $1 AND t.site_id = i.site_id AND t.vlan = l.vlan WHERE l.org_id = $1 AND l.mac = k.mac)`, s.org, macs)
	return s.touchAll(rows)
}

// touchRelabeled has the devices indexed again that are on a port with other neighbors, or on one that runs differently.
func (s *switches) touchRelabeled(ctx context.Context) error {
	places := map[topology.Place]bool{}
	for p := range s.relabeled {
		places[s.wiring.Place(p.Device, p.Port)] = true
	}
	if len(places) == 0 {
		return nil
	}
	devices, ports := columnsOf(places)
	rows, _ := s.Query(ctx, `SELECT DISTINCT m.device_id FROM unnest($2::text[], $3::text[]) AS p (device, port)
		JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = p.device AND l.port = p.port
		JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac`, s.org, devices, ports)
	return s.touchAll(rows)
}

// touchAll has devices indexed again.
func (s *switches) touchAll(rows pgx.Rows) error {
	list, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("ingest: finding devices to index again: %w", err)
	}
	for _, id := range list {
		s.Touch(id)
	}
	return nil
}
