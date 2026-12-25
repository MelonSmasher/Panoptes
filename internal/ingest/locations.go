package ingest

import (
	"cmp"
	"context"
	"encoding/json"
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
}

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
	// differs says that what the search index shows of it has changed.
	differs bool
	// changes is what of it is worth an event.
	changes []topology.Change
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
		n := located{Location: f}
		_, n.Current = at(f.VLAN, f.Place)
		m.now = append(m.now, n)
	}
	var before []topology.Location // the ones that really were its location
	for _, l := range stored {
		l.Place = w.Place(l.Device, l.Port) // the port can have become part of a LAG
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

	v := view{Wiring: s.wiring, hosts: map[topology.Place]int{}, asked: map[topology.Place]bool{}}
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
		x.news = s.hosts[m]
		for i := range x.now {
			if id := inventoryID[x.now[i].Device]; id != "" {
				x.now[i].Switch = id
			}
		}
		if len(x.was)+len(x.now) > 0 {
			s.moves = append(s.moves, x)
		}
	}
	return s.storeLocations(ctx)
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
	return s.addHosts(rows)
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
	rows, _ := s.Query(ctx, `SELECT mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at FROM locations
		WHERE org_id = $1 AND mac = ANY($2::macaddr[]) ORDER BY mac, vlan FOR UPDATE`, s.org, macs)
	out := map[identity.MAC][]located{}
	var mac net.HardwareAddr
	var l located
	var lastKnown *uint32
	var lastKnownAt *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &l.VLAN, &l.Device, &l.Switch, &l.Port, &l.Since, &l.Last, &l.Current, &lastKnown, &lastKnownAt}, func() error {
		x := l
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
	Ended           *time.Time `json:"ended_at,omitempty"`
	Reason          string     `json:"end_reason,omitempty"`
}

func (l located) row(m identity.MAC) locationRow {
	r := locationRow{
		MAC: m.String(), VLAN: l.VLAN, Device: l.Device, Switch: l.Switch, Port: l.Port,
		Since: l.Since, Last: l.Last, Current: l.Current,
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
		{`INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason)
			SELECT $1::text, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason
			FROM jsonb_populate_recordset(NULL::location_history, $2) ON CONFLICT DO NOTHING`, history},
		{`INSERT INTO locations AS l (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at)
			SELECT $1::text, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current, last_known_vlan, last_known_vlan_at FROM jsonb_populate_recordset(NULL::locations, $2)
			ON CONFLICT (org_id, mac, vlan) DO UPDATE SET infrastructure_device_id = EXCLUDED.infrastructure_device_id, switch_device_id = EXCLUDED.switch_device_id,
				port = EXCLUDED.port, since = EXCLUDED.since, last_seen = EXCLUDED.last_seen, current = EXCLUDED.current,
				last_known_vlan = EXCLUDED.last_known_vlan, last_known_vlan_at = EXCLUDED.last_known_vlan_at
			WHERE (l.infrastructure_device_id, l.port, l.since, l.current, l.last_known_vlan, l.last_known_vlan_at) IS DISTINCT FROM (EXCLUDED.infrastructure_device_id, EXCLUDED.port, EXCLUDED.since, EXCLUDED.current, EXCLUDED.last_known_vlan, EXCLUDED.last_known_vlan_at)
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
	var macs, spaces []string
	for _, m := range s.moves {
		if m.differs {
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
	var newcomers []newcomer
	// A device can have several addresses on a port, and when it moves, all of them do.
	type told struct {
		device   string
		from, to topology.Place
	}
	moved := map[told]bool{}
	for _, m := range s.moves {
		device := owners[m.mac]
		if device == "" || !m.differs {
			continue
		}
		s.Touch(identity.DeviceID(device))
		if !m.news {
			continue
		}
		for _, c := range m.changes {
			move := told{device, c.From.Place, c.To.Place}
			c.Moved = c.Moved && !moved[move]
			moved[move] = moved[move] || c.Moved
			if err := s.announceChange(ctx, device, c); err != nil {
				return err
			}
		}
		for _, n := range m.now {
			if !slices.ContainsFunc(m.was, func(l located) bool { return l.Place == n.Place }) &&
				!slices.ContainsFunc(newcomers, func(a newcomer) bool { return a.device == device && a.to.Place == n.Place }) {
				newcomers = append(newcomers, newcomer{device, n.Location})
			}
		}
	}
	if err := s.announceNewcomers(ctx, newcomers); err != nil {
		return err
	}
	return s.touchRelabeled(ctx)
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

func (s *switches) announceChange(ctx context.Context, device string, c topology.Change) error {
	if s.place(c.From).SwitchDeviceId == "" || s.place(c.To).SwitchDeviceId == "" {
		return nil // the switch has been taken away
	}
	baseline, err := s.known(ctx, c.To)
	if err != nil {
		return err
	}
	event := func() *eventsv1.Event {
		return &eventsv1.Event{OccurredAt: timestamppb.New(c.To.Since), Baseline: baseline, DeviceId: &device}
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
		ev.Detail = &eventsv1.Event_DeviceVlanChanged{DeviceVlanChanged: &eventsv1.DeviceVlanChanged{From: s.place(c.From), To: s.place(c.To)}}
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
			JOIN location_history h ON h.org_id = $1 AND h.infrastructure_device_id = ANY (`+inventory.SameSwitch("k.device")+`) AND h.port = k.port AND h.mac = m.mac
			WHERE m.org_id = $1 AND m.device_id = k.owner)
		OR EXISTS (SELECT 1 FROM device_macs m
			JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = k.device AND l.port = k.port AND l.mac = m.mac AND l.since < k.since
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
		s.Event(&eventsv1.Event{
			OccurredAt: timestamppb.New(a.to.Since), Baseline: baseline, DeviceId: &a.device,
			Detail: &eventsv1.Event_DeviceNewOnPort{DeviceNewOnPort: &eventsv1.DeviceNewOnPort{Location: s.place(a.to)}},
		})
	}
	return nil
}

// touchRelabeled has the devices indexed again that are on a port with other neighbors.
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
