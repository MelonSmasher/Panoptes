package ingest

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// An eye takes a first look at gear in a management network before anybody knows which device it is. What it reads there
// is only kept beside the try. Nothing here makes a device of it, or adds anything to one: the api decides that, once it's
// all here. See internal/api/gear_tries.go.

// tryRow is a first look that an eye takes now.
type tryRow struct {
	ID, Eye         string
	Engine          []byte
	Daily           bool
	LastVersion     int64
	Report, Retired *time.Time
}

func loadTries(ctx context.Context, q db.Querier, org string) (map[string]tryRow, error) {
	rows, _ := q.Query(ctx, `SELECT try_id, eye_id, engine_id, false,0::bigint,NULL::timestamptz,NULL::timestamptz FROM gear_tries WHERE org_id = $1 AND state = 'trying'
 UNION ALL SELECT g.try_id,g.eye_id,CASE WHEN (`+mayuse.VersionInUse("s")+`)='v3' THEN `+mayuse.LastEngine+` END,true,coalesce(g.last_version,0),g.last_report,d.out_of_service_at
 FROM gear_daily g JOIN infrastructure_devices d USING(org_id,infrastructure_device_id) JOIN infrastructure_snmp s USING(org_id,infrastructure_device_id)
 WHERE g.org_id=$1 AND NOT g.closed AND NOT g.conflict AND d.retired_after IS NOT NULL AND `+mayuse.NobodyDeleted("d")+` AND (g.last_version IS NOT NULL OR g.asked_at>d.out_of_service_at) AND d.last_poller_eye_id=g.eye_id
 AND ((`+mayuse.VersionInUse("s")+`)<>'v3' OR `+mayuse.LastEngine+` IS NOT NULL)`, org)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[tryRow])
	if err != nil {
		return nil, fmt.Errorf("ingest: loading what's being tried: %w", err)
	}
	tries := map[string]tryRow{}
	for _, t := range list {
		tries[t.ID] = t
	}
	return tries, nil
}

// ownAddresses is how many addresses of a device are kept beside a try. It can say whatever it likes.
const ownAddresses = 4096

// oneLook is how far apart the start of an engine can seem at two readings of one first look, which are minutes apart.
// Some count it slowly, or take several tries to answer.
const oneLook = time.Minute

// noteTry keeps what a first look has found.
func noteTry(ctx context.Context, tx pgx.Tx, r *run, t tryRow) error {
	// Results can come in any order. What's older than what has counted already changes nothing.
	var answered, unitsAt, interfacesAt, addressesAt *time.Time
	if err := tx.QueryRow(ctx, `SELECT answered_at, units_at, interfaces_at, addresses_at FROM gear_tries WHERE org_id = $1 AND try_id = $2`, r.org, t.ID).Scan(&answered, &unitsAt, &interfacesAt, &addressesAt); err != nil {
		return fmt.Errorf("ingest: reading what a first look has found: %w", err)
	}
	before := func(at *time.Time) bool { return at != nil && r.started.Before(*at) }
	late := before(answered)
	set := func(sql string, args ...any) error {
		if _, err := tx.Exec(ctx, `UPDATE gear_tries SET `+sql+` WHERE org_id = $1 AND try_id = $2 AND state = 'trying'`, append([]any{r.org, t.ID}, args...)...); err != nil {
			return fmt.Errorf("ingest: keeping what a first look has found: %w", err)
		}
		return nil
	}
	// An eye whose clock is behind says that it was over before it began. It's asked again after a day or a week from then, so that would come too early.
	ended := func(at string) string { return `greatest(` + at + `::timestamptz, made_at)` }
	end := func(state string) error {
		return set(`state = $3, ended_at = `+ended("$4"), state, r.finished)
	}
	if !r.header.GetComplete() {
		// What has signed an answer has taken the login. The rest of its tables can still go wrong.
		has := func(code envelopev1.SnapshotErrorCode) bool {
			return slices.ContainsFunc(r.header.GetErrors(), func(e *envelopev1.SnapshotError) bool { return e.GetCode() == code })
		}
		switch {
		case late:
			return nil
		case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_OTHER_DEVICE):
			return end("other")
		case has(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH):
			said := ""
			for _, e := range r.header.GetErrors() {
				if e.GetCode() == envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH {
					said = topology.Line(e.GetMessage())
					break
				}
			}
			return set(`state = CASE WHEN answered_at IS NULL THEN 'refused' ELSE state END, ended_at = CASE WHEN answered_at IS NULL THEN `+ended("$3")+` END, why = CASE WHEN answered_at IS NULL THEN left($4, 300) ELSE why END`, r.finished, said)
		}
		return nil // it's tried again, and whoever tends the tries ends it after a while
	}
	e := engineOf(r.header)
	if e == nil || !slices.Equal(e.GetId(), t.Engine) {
		if late {
			return nil
		}
		return end("other") // the eye sees to that itself, but it's the eye's word
	}
	started := r.started.Add(-time.Duration(e.GetSeconds()) * time.Second)
	// What's read here has to be of one device. Two that were restored from one configuration have the same engine ID, and
	// after a power cut, the other one can answer at this address. It hasn't started as often, or not at the same moment.
	var another bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(answered_at IS NOT NULL AND (boots <> $3 OR abs(extract(epoch FROM started_at - $4::timestamptz)) > $5), false) FROM gear_tries WHERE org_id = $1 AND try_id = $2`,
		r.org, t.ID, int64(e.GetBoots()), started, oneLook.Seconds()).Scan(&another); err != nil {
		return fmt.Errorf("ingest: reading who has answered a first look: %w", err)
	}
	switch {
	case another && late:
		return nil
	case another:
		return end("other")
	case !late:
		if err := set(`first_answered_at = coalesce(first_answered_at, $3), answered_at = $3, boots = $4, started_at = $5`, r.started, int64(e.GetBoots()), started); err != nil {
			return err
		}
	}
	switch rows := r.rows.GetRows().(type) {
	case *envelopev1.SnapshotChunk_SnmpSystem:
		if before(unitsAt) {
			return nil
		}
		var serials []string
		for _, u := range rows.SnmpSystem.GetUnits() {
			if s := meaning(u.GetSerialNumber()); s != "" && u.GetClass() == envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS && !slices.Contains(serials, s) && len(serials) < serialsKept {
				serials = append(serials, s)
			}
		}
		slices.Sort(serials)
		// It's only asked what it's made of once its interfaces have been read, so the first reading says nothing about that.
		return set(`system_name = $3, serial_numbers = coalesce($4::text[], '{}'), units_at = CASE WHEN interfaces_at IS NOT NULL OR $5 THEN $6::timestamptz ELSE units_at END`,
			topology.Line(rows.SnmpSystem.GetSysName()), serials, len(rows.SnmpSystem.GetUnits()) > 0, r.started)
	case *envelopev1.SnapshotChunk_SnmpInterfaces:
		if before(interfacesAt) {
			return nil
		}
		return set(`interfaces_at = $3, port_macs = $4::text[]::macaddr[]`, r.started, macTexts(portsOf(topology.ReadPorts(rows.SnmpInterfaces))))
	case *envelopev1.SnapshotChunk_SnmpAddresses:
		if contextOf(r) != "" || before(addressesAt) {
			return nil // another routing table, whose addresses mean something else
		}
		list := []netip.Addr{}
		for _, a := range rows.SnmpAddresses.GetAddresses() {
			unicast := a.GetType() == envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNSPECIFIED || a.GetType() == envelopev1.InterfaceAddressType_INTERFACE_ADDRESS_TYPE_UNICAST
			if ip := ipOf(a.GetIp()).Unmap(); a.GetVrf() == "" && unicast && ip.Is4() && !ip.IsLoopback() && !ip.IsUnspecified() && len(list) < ownAddresses {
				list = append(list, ip)
			}
		}
		return set(`addresses_at = $3, own_addresses = $4::inet[]`, r.started, list)
	}
	return nil
}

// portsOf are the MACs of a device's physical ports. Some switches don't say those. Then it's the address of the bridge, or
// if there's none, those of all interfaces.
func portsOf(ports *topology.Ports) (macs []identity.MAC) {
	if ports == nil {
		return nil
	}
	for _, x := range ports.List {
		if x.Physical() && !x.MAC.IsZero() {
			macs = append(macs, x.MAC)
		}
	}
	if hardware.TellsNothing(macs) {
		if macs = []identity.MAC{ports.Base}; hardware.TellsNothing(macs) {
			macs = ports.MACs()
		}
	}
	slices.SortFunc(macs, identity.MAC.Compare)
	macs = slices.Compact(macs)
	return macs[:min(len(macs), portsKept)]
}

// madeOfWhat is what a reading says about the hardware of a device, if it's one of those that do, and the column of
// infrastructure_state that says when that table was last read.
func madeOfWhat(r *run) (is hardware.Facts, table string) {
	switch rows := r.rows.GetRows().(type) {
	case *envelopev1.SnapshotChunk_SnmpInterfaces:
		is.Ports = portsOf(topology.ReadPorts(rows.SnmpInterfaces))
		return is, "interfaces_at"
	case *envelopev1.SnapshotChunk_SnmpSystem:
		for _, u := range rows.SnmpSystem.GetUnits() {
			if serial := meaning(u.GetSerialNumber()); serial != "" && u.GetClass() == envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS {
				is.Serials = append(is.Serials, serial)
			}
		}
		return is, "system_at"
	}
	return is, ""
}

// deletedAnswer says whether a reading is of gear that somebody has deleted, before any of it gets into a device's history. own says that it comes from
// the very device that the entry is about. Otherwise, a deleted switch answers where another one was, and that one is still to be read once it turns up.
func (s *switches) deletedAnswer(ctx context.Context, p *polled, was, is hardware.Facts, own bool) (bool, error) {
	record := ""
	if own {
		record = p.ID
		// Its tables come one by one. What this one doesn't say is as it was.
		if len(is.Serials) == 0 {
			is.Serials = was.Serials
		}
		if len(is.Ports) == 0 {
			is.Ports = was.Ports
		}
	}
	return deletion.NoteAnswer(ctx, s.Tx, s.org, record, deletion.Heard{Engine: p.engine.GetId(), Ports: macTexts(is.Ports), Serials: is.Serials, More: !own}, "")
}

// sameLife is how far apart the start of an engine can seem at two readings of the same one, in between which the clock
// of the eye's host may have been set.
const sameLife = 5 * time.Minute

// sameEngine says that the engine that has signed at a time has gone on without a break since what's known of it.
func sameEngine(e *envelopev1.SnmpEngine, at time.Time, engine []byte, boots *int64, started *time.Time) bool {
	return e != nil && slices.Equal(e.GetId(), engine) && boots != nil && *boots == int64(e.GetBoots()) && started != nil &&
		at.Add(-time.Duration(e.GetSeconds())*time.Second).Sub(*started).Abs() <= sameLife
}

// stillIt reports whether a reading is of the device that it's meant to be. It's asked for gear that's read because of a
// management network: any device there takes the network's login, so after a power cut, another one can answer at the
// address, with the same login and even the same name. What a device says doesn't get into another one's history.
//
// As long as an engine goes on without a break, it's the same device. After that, only its hardware says so, and nothing
// else counts before its interfaces or its serial numbers have been read. If those are of another device, or say too
// little, whoever is there is looked at as if it were new. Only other hardware says that the known one is gone.
//
// Readings can come in any order. One that's older than what has said who it is changes nothing about that, whatever is
// in it.
func (s *switches) stillIt(ctx context.Context, p *polled, r *run) (bool, error) {
	switch {
	case p.displaced:
		return false, nil
	case !p.ByNetwork:
		return s.stillSet(ctx, p, r)
	case p.V2C && p.engine == nil: // or its new login has worked, and that one signs
		return s.stillPressed(ctx, p, r)
	}
	var first time.Time
	var was hardware.Facts
	var macs []net.HardwareAddr
	var engine []byte
	var boots *int64
	var started, identityAt, answeredAt *time.Time
	err := s.QueryRow(ctx, `SELECT h.first_at, h.serial_numbers, h.port_macs, h.engine_id, h.engine_boots, h.engine_started_at, h.identity_at, s.answered_at FROM infrastructure_hardware h LEFT JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
		WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 ORDER BY h.first_at DESC LIMIT 1`, s.org, p.ID).Scan(&first, &was.Serials, &macs, &engine, &boots, &started, &identityAt, &answeredAt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil // nobody knows who that was, so nobody can tell. See tender.admit, which always writes it down
	case err != nil:
		return false, fmt.Errorf("ingest: reading what a device was made of: %w", err)
	}
	for _, m := range macs {
		was.Ports = append(was.Ports, macOf(m))
	}
	e := p.engine
	if e == nil {
		return false, nil // nobody has signed that
	}
	began := r.started.Add(-time.Duration(e.GetSeconds()) * time.Second)
	goesOn := sameEngine(e, r.started, engine, boots, started)

	// After another start, what was last taken from it counts, whichever table that was. Within the same one, its tables
	// can overtake each other, and only a newer one of the same kind counts.
	p.late = identityAt != nil && r.started.Before(*identityAt) || !goesOn && (answeredAt != nil && r.started.Before(*answeredAt) || r.started.Before(p.answered))
	is, table := madeOfWhat(r)
	p.late = p.late || r.started.Before(p.readAt[table])
	v := hardware.CompareHere(was, is)
	if !p.late {
		own := v == hardware.Same || goesOn && v != hardware.Another
		if deleted, err := s.deletedAnswer(ctx, p, was, is, own); err != nil || deleted && own {
			return false, err
		}
	}
	if hardware.TellsNothing(is.Ports) && len(is.Serials) == 0 {
		return goesOn, nil
	}
	split := v == hardware.Same && len(was.Serials) > 1 && was.LessThanHalf(is)
	if split && time.Duration(e.GetSeconds())*time.Second < hardware.StackStarts {
		return false, nil // the others may still be starting
	}
	if p.late {
		return !split && (v == hardware.Same || goesOn && v == hardware.Unclear), nil
	}
	if split {
		// A stack has split, and a larger part can be somewhere else. This one is read on at once, as a device of its own:
		// whoever tends the tries sees to that, and to who has the history. With half of it here, there's nothing to ask.
		for _, sql := range []string{
			`UPDATE infrastructure_devices SET displaced_at = $3, other_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND ($4::text[], $5::text[], $6::timestamptz, $7::bytea) IS NOT NULL`,
			`UPDATE infrastructure_hardware SET part_since = $3, part_serials = $4, part_ports = $5::text[]::macaddr[], identity_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND first_at = $6 AND $7::bytea IS NOT NULL`,
			`UPDATE infrastructure_snmp SET engine_id = $7 WHERE org_id = $1 AND infrastructure_device_id = $2 AND ($3::timestamptz, $4::text[], $5::text[], $6::timestamptz) IS NOT NULL`,
		} {
			if _, err := s.Exec(ctx, sql, s.org, p.ID, r.started, append([]string{}, is.Serials...), macTexts(is.Ports), first, e.GetId()); err != nil {
				return false, fmt.Errorf("ingest: noting that a stack has split: %w", err)
			}
		}
		p.displaced = true
		return false, nil
	}
	switch {
	case v == hardware.Same:
		if goesOn && began.Sub(*started).Abs() <= sameLife/5 {
			return true, nil // most readings are like this, and there's nothing to write
		}
		if _, err := s.Exec(ctx, `UPDATE infrastructure_hardware SET engine_id = $4, engine_boots = $5, engine_started_at = $6, identity_at = $7
			WHERE org_id = $1 AND infrastructure_device_id = $2 AND first_at = $3`, s.org, p.ID, first, e.GetId(), int64(e.GetBoots()), began, r.started); err != nil {
			return false, fmt.Errorf("ingest: noting that a device has started again: %w", err)
		}
		return true, nil
	case v == hardware.Unclear && (goesOn || !hardware.Comparable(was, is)):
		// Nobody has changed it while it was running. Or there's nothing to compare yet: its serial numbers can come before
		// its interfaces. That's no reason to doubt it, and only its interfaces say more.
		return goesOn, nil
	}
	p.displaced = true
	p.replacement = v == hardware.Another
	if _, err := s.Exec(ctx, `UPDATE infrastructure_devices SET displaced_at = $3, other_at = CASE WHEN $4 THEN $3::timestamptz END WHERE org_id = $1 AND infrastructure_device_id = $2 AND displaced_at IS NULL`,
		s.org, p.ID, r.started, v == hardware.Another); err != nil {
		return false, fmt.Errorf("ingest: noting that something else is at a device's address: %w", err)
	}
	// Whoever is there is looked at next, and only the engine that's there now gets anything signed. The eyes ask for that
	// once a day, and this one has just signed.
	if _, err := s.Exec(ctx, `INSERT INTO engine_answers AS a (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
		ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET engine_id = EXCLUDED.engine_id, boots = EXCLUDED.boots, started_at = EXCLUDED.started_at, answered_at = EXCLUDED.answered_at
		WHERE a.answered_at < EXCLUDED.answered_at`, s.org, p.Space, p.Address, r.eye, e.GetId(), int64(e.GetBoots()), began, r.started); err != nil {
		return false, fmt.Errorf("ingest: noting which engine is at a device's address: %w", err)
	}
	return false, nil
}

// stillPressed is stillIt for what's read over SNMPv2c after a press. Nobody signs anything there, and whoever has the address
// can know the community string, or take any. So its hardware has to say that it's the one that somebody has pressed for:
//
//   - Its first reading that says what it's made of is written down, see noteHardware. The same hardware goes on.
//   - Other hardware ends the press, and nothing that it says is kept. People choose again whether that one is read.
//   - What says too little, such as a table of neighbors, counts as long as the press stands: see mayuse.PressStands. If it goes by
//     another name, that waits for its interfaces, which are read right after it or a few minutes later.
func (s *switches) stillPressed(ctx context.Context, p *polled, r *run) (bool, error) {
	p.unsure = false
	stands, err := mayuse.PressStands(ctx, s, s.org, p.ID)
	if err != nil {
		return false, err
	}
	var last time.Time
	var was hardware.Facts
	var macs []net.HardwareAddr
	err = s.QueryRow(ctx, `SELECT last_at, serial_numbers, port_macs FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT 1`, s.org, p.ID).Scan(&last, &was.Serials, &macs)
	if errors.Is(err, pgx.ErrNoRows) {
		is, _ := madeOfWhat(r)
		deleted, err := s.deletedAnswer(ctx, p, was, is, stands)
		return stands && !deleted, err
	}
	if err != nil {
		return false, fmt.Errorf("ingest: reading what a device was made of: %w", err)
	}
	for _, m := range macs {
		was.Ports = append(was.Ports, macOf(m))
	}
	is, table := madeOfWhat(r)
	if !r.started.Before(last) && !r.started.Before(p.readAt[table]) {
		// An empty entry is a press that nobody has answered yet, or one that other hardware has ended. That one doesn't stand any more.
		v := hardware.CompareHere(was, is)
		own := v == hardware.Same || stands && len(was.Serials) == 0 && len(was.Ports) == 0
		if deleted, err := s.deletedAnswer(ctx, p, was, is, own); err != nil || deleted && v != hardware.Another {
			return false, err // if it isn't clear yet whether that ends the press, this at least isn't of the device
		}
	}
	if !hardware.Comparable(was, is) {
		if len(is.Ports) > 0 && !hardware.TellsNothing(was.Ports) {
			return false, nil // it had ports that say which device it is, and these don't
		}
		p.unsure = !hardware.TellsNothing(was.Ports)
		return stands, nil
	}
	switch hardware.CompareHere(was, is) {
	case hardware.Same:
		return true, nil
	case hardware.Unclear:
		p.unsure = true
		return stands, nil
	}
	if r.started.Before(last) || r.started.Before(p.readAt[table]) {
		return false, nil // who's there now is known from a newer one
	}
	p.replacement = true
	return false, s.endPress(ctx, p, r.started)
}

// endPress has nobody ask any more what's at the address of a device, because it's other hardware than what somebody has pressed for.
// If that's chosen again, it begins anew with what it's made of: an empty entry says that.
func (s *switches) endPress(ctx context.Context, p *polled, at time.Time) error {
	for _, sql := range []string{
		`UPDATE infrastructure_devices SET other_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND other_at IS NULL`,
		`UPDATE infrastructure_snmp SET approved_macs = '{}', pressed_address_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2 AND $3::timestamptz IS NOT NULL`,
		`INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at) VALUES ($1, $2, $3, $3) ON CONFLICT DO NOTHING`,
		// What it called itself isn't the device's name either.
		`DELETE FROM infrastructure_snapshots WHERE org_id = $1 AND infrastructure_device_id = $2 AND method = 'snmp_system' AND pending AND $3::timestamptz IS NOT NULL`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, at); err != nil {
			return fmt.Errorf("ingest: noting that other hardware answers a community string: %w", err)
		}
	}
	return inventory.TellEye(ctx, s, s.org, p.ID)
}
