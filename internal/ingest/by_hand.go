package ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
)

// itsMakeup is what's known of the hardware of a device that somebody has set by hand: the newest row of infrastructure_hardware.
type itsMakeup struct {
	first, last time.Time
	was         hardware.Facts
	engine      []byte
	boots       *int64
	started     *time.Time
	unclear     *time.Time
	// since is when a wait has begun, said is what whoever answers has said of its hardware since then, and heard is when that last was. See stillSet.
	since, heard *time.Time
	said         hardware.Facts
}

// decided says that the wait is over, and that it has stayed unclear who's there. What's missing can still come.
func (m *itsMakeup) decided() bool {
	return m.since != nil && m.unclear != nil && !m.unclear.Before(m.since.Add(hardware.Wait))
}

// ran notes which engine has signed, and since when it has been running.
func (m *itsMakeup) ran(e *envelopev1.SnmpEngine, at time.Time) {
	if e != nil {
		boots, started := int64(e.GetBoots()), at.Add(-time.Duration(e.GetSeconds())*time.Second)
		m.engine, m.boots, m.started = e.GetId(), &boots, &started
	}
}

// unconfirmed keeps inconclusive evidence out of the old device’s history.
// Once the deadline passes, show uncertainty instead of extending the wait.
func (s *switches) unconfirmed(ctx context.Context, p *polled, r *run, m *itsMakeup) (bool, error) {
	if m.since == nil || m.decided() || m.heard != nil && r.started.Before(*m.heard) || !r.started.After(m.last) {
		return false, nil
	}
	m.heard = &r.started
	if r.started.Sub(*m.since) >= hardware.Wait {
		m.unclear = &r.started
	}
	return false, s.keepMade(ctx, p, m)
}

// stillSet is stillIt for what somebody has set by hand. They have said where it's read, and with which login. But a device is its hardware: if
// that's surely another one, it gets an entry of its own, set by hand like the old one, and the old one keeps its history. This only marks it, and
// writes down what's there now. See giveOwnEntries in internal/api/gear_successors.go.
//
// "It fits" is hardware.CompareHere, with the ports or the serial numbers that were known before. "Goes in" means into the history of the device.
//
//	state     what comes in                                       what follows
//	1 settled it has run on since before, or it fits              goes in
//	2 settled it has started, and hasn't said yet whether it      nothing goes in from now on: waiting
//	          fits, or it doesn't fit
//	3 waiting it has run on since before, or it fits              goes in: settled, and nothing has happened
//	4 waiting anything else, for an hour                          what it says of its hardware is gathered
//	5 waiting its interfaces or its serial numbers after that     one decision by all that was gathered. Surely another one: marked. These are
//	                                                              its interfaces, and nothing is missing: that's what it's made of now, settled.
//	                                                              Otherwise: unclear
//	6 waiting neither of them for an hour, or three times as long the api ends the wait: settled, and nothing has happened (giveSuccessors)
//	          as it takes between two readings of its interfaces
//	7 unclear anything                                            goes in, until its interfaces or serial numbers say who it is: settled, or marked
//	8 any     a person says that it was replaced                  waiting, as if for an hour already (itWasReplaced)
//
// Nothing else ends or prolongs a wait, not even another start, and what was known before is never mixed into what's gathered. Unclear doesn't end by itself.
//
//   - A reading that's older than the last one, than the wait, or than what was gathered last, changes no state. It goes in if it's surely of the device itself. If
//     nobody was in doubt yet at that time, or it's unclear by now, it's enough that nothing speaks against it.
//   - A serial number that fits isn't enough if other ports were gathered: some makers give all of a model the same one.
//   - Over SNMPv2c, only the interfaces come with a clock, so other tables don't say that it has started. If serial numbers don't fit, and its own ports follow them
//     twice, with no others in between, they're its own: an update has changed how they're written. See followed.
//   - If nothing is known of its hardware, or an older eye doesn't say who has signed, there's nothing to go by, and everything goes in.
func (s *switches) stillSet(ctx context.Context, p *polled, r *run) (bool, error) {
	if !p.V2C && p.engine == nil {
		return true, nil
	}
	m, err := s.madeOf(ctx, p)
	if err != nil || m == nil || noFacts(m.was) {
		return err == nil, err
	}
	is, table := madeOfWhat(r)
	signed, says, ports, interfaces := p.engine != nil, !noFacts(is), !hardware.TellsNothing(is.Ports), table == "interfaces_at"
	same, started := p.goesOn(r, m)
	old, decided := hardware.CompareHere(m.was, is), m.decided()
	// A delayed unsigned serial cannot identify the owner of an earlier address.
	// Once initial inventory is complete, do not attach a first serial to a
	// port-only identity without evidence of continuity. Otherwise the next
	// interface update can adopt a different device's serial from the table.
	if len(is.Serials) != 0 && !same {
		if !signed && r.started.Before(m.last) {
			return false, nil
		}
		if len(m.was.Serials) == 0 && m.last.After(m.first) && m.since == nil && !started {
			return false, nil
		}
	}
	// A single matching serial can be shared by different units. Without a
	// continuous run, it cannot identify a previously multi-unit stack alone.
	if !same && !ports && len(m.was.Serials) > 1 && len(is.Serials) == 1 && slices.Contains(m.was.Serials, is.Serials[0]) {
		// A stack reporting just its master's MAC can elect another unit. Its
		// first signed interface report and a matching serial can agree, but
		// never combine those if a different serial has already been collected.
		if !signed || m.since == nil || len(m.said.Ports) == 0 || len(m.said.Serials) != 0 || len(m.was.Ports) != 1 {
			return s.unconfirmed(ctx, p, r, m)
		}
	}
	if says && !ports && m.since != nil {
		old = hardware.CompareHere(m.was, hardware.Facts{Serials: is.Serials, Ports: m.said.Ports})
	}
	// After a restart a single serial alone cannot establish continuity.
	// Keep the existing device's identity until an interface report agrees.
	if (!same || decided) && !ports && len(is.Serials) == 1 && slices.Contains(m.was.Serials, is.Serials[0]) && (started || m.since != nil) &&
		(hardware.TellsNothing(m.said.Ports) || len(m.said.Serials) > 0 && !slices.Contains(m.said.Serials, is.Serials[0]) || len(m.was.Ports) == 1 && len(m.said.Ports) > 1) {
		return s.unconfirmed(ctx, p, r, m)
	}
	// A partial stack returning after another unit answered must not inherit
	// the other unit's serials when the waiting period expires.
	if ports && old == hardware.Unclear && m.since != nil && len(m.said.Serials) > 0 {
		if part, _ := m.was.HasPart(is); part {
			m.said.Serials = nil
		}
	}
	if !r.started.After(m.last) || !r.started.After(p.readAt[table]) || m.since != nil && r.started.Before(*m.since) {
		return old == hardware.Same || old != hardware.Another && (m.since == nil || same || !signed && !says && !interfaces), nil
	}
	if m.since != nil && m.heard != nil && r.started.Before(*m.heard) {
		return old == hardware.Same || same || decided && old != hardware.Another, nil
	}
	// An unchanged engine cannot override conflicting hardware or confirm a device known only by its ports.
	if m.since != nil && (old == hardware.Another || len(m.was.Serials) == 0 && !ports) {
		same = false
	}
	if says || interfaces {
		m.heard = &r.started
	}

	switch {
	case old == hardware.Same || same && !decided: // 1, 3, 7
		if m.since == nil && (same || !signed) && (len(is.Serials) == 0 || len(m.said.Serials) == 0) {
			return true, nil // most readings are like this
		}
		var kept hardware.Facts
		if old == hardware.Same {
			if !signed && ports {
				kept = m.followed(is.Ports)
			} else if !ports && decided {
				// Only use ports after the wait. A returning device can report its serial before its own interfaces.
				is.Ports = m.said.Ports
			}
			m.is(is)
		}
		m.since, m.said = nil, kept
		m.ran(p.engine, r.started)
		return true, s.keepMade(ctx, p, m)
	case m.since == nil && !started && !(says && hardware.Comparable(m.was, is)), decided && !started && !says: // 1, 7
		return true, nil
	case m.since == nil: // 2
		if !ports && slices.Equal(is.Serials, m.said.Serials) {
			is.Ports = m.said.Ports // see followed
		}
		m.since, m.heard, m.said = &r.started, &r.started, is
	case hardware.CompareHere(m.said, is) == hardware.Another:
		m.said = is // it isn't the one that has answered before, either
	default:
		if len(is.Serials) > 0 {
			m.said.Serials = is.Serials
		}
		if ports {
			m.said.Ports = is.Ports
		}
	}

	// The old one can be back, and something else of it can come first. That mustn't decide anything by what was gathered before.
	v := hardware.CompareHere(m.was, m.said)
	switch {
	case v == hardware.Same: // 3
	case !decided && (!says && !interfaces || r.started.Sub(*m.since) < hardware.Wait): // 4
		return false, s.keepMade(ctx, p, m)
	case v == hardware.Another: // 5, 7
		return false, s.markOther(ctx, p, r, m)
	case !interfaces || len(m.was.Serials) > 0 && len(m.said.Serials) == 0 || !hardware.TellsNothing(m.was.Ports) && hardware.TellsNothing(m.said.Ports): // 5, 7
		if !decided {
			m.unclear = &r.started
		}
		// A different serial can discard the ports we were waiting on.
		// Keep it as pending evidence until we can compare ports again.
		// Writing the system table now would give it to the old device.
		if len(m.was.Serials) == 0 && len(is.Serials) > 0 && hardware.TellsNothing(m.said.Ports) {
			return false, s.keepMade(ctx, p, m)
		}
		m.ran(p.engine, r.started)
		return true, s.keepMade(ctx, p, m)
	}
	m.is(m.said)
	m.since, m.said = nil, hardware.Facts{}
	m.ran(p.engine, r.started)
	return true, s.keepMade(ctx, p, m)
}

// is takes over what the device has said of its hardware, now that it's clear that it was itself.
func (m *itsMakeup) is(f hardware.Facts) {
	if len(f.Serials) > 0 {
		m.was.Serials = f.Serials
	}
	if !hardware.TellsNothing(f.Ports) {
		m.was.Ports = f.Ports
	}
	if m.since != nil {
		m.unclear = nil
	}
}

// followed is for when the device's own ports come after serial numbers that didn't fit. Unless they came after other ports, both are kept, outside of any
// wait. If the same numbers come again, these ports are gathered along with them, and if the device's own follow once more, the numbers are its own.
func (m *itsMakeup) followed(ports []identity.MAC) (kept hardware.Facts) {
	switch {
	case m.since == nil || len(m.said.Serials) == 0:
	case hardware.TellsNothing(m.said.Ports):
		return hardware.Facts{Serials: m.said.Serials, Ports: ports}
	case hardware.CompareHere(hardware.Facts{Ports: m.was.Ports}, hardware.Facts{Ports: m.said.Ports}) == hardware.Same:
		m.was.Serials = m.said.Serials
	}
	return hardware.Facts{}
}

func noFacts(f hardware.Facts) bool {
	return len(f.Serials) == 0 && hardware.TellsNothing(f.Ports)
}

// goesOn says whether a device is still running since the start that was known before, or has surely started since then. If nobody has signed, only its
// interfaces come with its clock. Neither: nobody knows.
func (p *polled) goesOn(r *run, m *itsMakeup) (same, started bool) {
	if p.engine != nil {
		same = sameEngine(p.engine, r.started, m.engine, m.boots, m.started)
		return same, !same && len(m.engine) > 0 && m.started != nil
	}
	if p.states == nil || p.started.IsZero() || p.states.Clock.Started().IsZero() {
		return false, false
	}
	same = p.states.Clock.SameStart(p.started)
	return same, !same
}

// madeOf reads what's known of a device's hardware. nil: nothing.
func (s *switches) madeOf(ctx context.Context, p *polled) (*itsMakeup, error) {
	var m itsMakeup
	var was, said []net.HardwareAddr
	err := s.QueryRow(ctx, `SELECT first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at, unclear_since, part_since, identity_at, part_serials, part_ports FROM infrastructure_hardware
		WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT 1`, s.org, p.ID).
		Scan(&m.first, &m.last, &m.was.Serials, &was, &m.engine, &m.boots, &m.started, &m.unclear, &m.since, &m.heard, &m.said.Serials, &said)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil //nolint:nilnil // see above
	}
	if err != nil {
		return nil, fmt.Errorf("ingest: reading what a device was made of: %w", err)
	}
	for _, x := range was {
		m.was.Ports = append(m.was.Ports, macOf(x))
	}
	for _, x := range said {
		m.said.Ports = append(m.said.Ports, macOf(x))
	}
	return &m, nil
}

func (s *switches) keepMade(ctx context.Context, p *polled, m *itsMakeup) error {
	if _, err := s.Exec(ctx, `UPDATE infrastructure_hardware SET serial_numbers = $4, port_macs = $5::text[]::macaddr[], engine_id = $6, engine_boots = $7, engine_started_at = $8, unclear_since = $9,
			part_since = $10, part_serials = $11, part_ports = $12::text[]::macaddr[], identity_at = $13 WHERE org_id = $1 AND infrastructure_device_id = $2 AND first_at = $3`,
		s.org, p.ID, m.first, append([]string{}, m.was.Serials...), macTexts(m.was.Ports), m.engine, m.boots, m.started, m.unclear,
		m.since, append([]string{}, m.said.Serials...), macTexts(m.said.Ports), m.heard); err != nil {
		return fmt.Errorf("ingest: noting what a device is made of: %w", err)
	}
	return nil
}

// markOther notes that other hardware is where somebody has set a device, and what it has said of itself.
func (s *switches) markOther(ctx context.Context, p *polled, r *run, m *itsMakeup) error {
	var other itsMakeup
	other.ran(p.engine, r.started)
	if _, err := s.Exec(ctx, `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, identity_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
		VALUES ($1, $2, $3, $3, $3, $4, $5::text[]::macaddr[], $6, $7, $8)`,
		s.org, p.ID, r.started, append([]string{}, m.said.Serials...), macTexts(m.said.Ports), other.engine, other.boots, other.started); err != nil {
		return fmt.Errorf("ingest: noting which other hardware is where somebody has set a device: %w", err)
	}
	if _, err := s.Exec(ctx, `UPDATE infrastructure_devices SET displaced_at = $3, other_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, p.ID, r.started); err != nil {
		return fmt.Errorf("ingest: noting that other hardware is where somebody has set a device: %w", err)
	}
	if m.decided() {
		m.unclear = nil
	}
	m.since, m.said = nil, hardware.Facts{}
	p.displaced, p.replacement = true, true
	return s.keepMade(ctx, p, m)
}
