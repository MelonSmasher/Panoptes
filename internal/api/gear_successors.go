package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// giveSuccessors gives what has taken the place of gear that somebody has set by hand an entry of its own, in all organizations. That's no matter of
// management networks, so it's also done where Panoptes doesn't read gear by itself.
func (s *Server) giveSuccessors(ctx context.Context) error {
	if err := inventory.EndWaits(ctx, s.pool, s.now()); err != nil {
		return err
	}
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT org_id FROM infrastructure_devices WHERE displaced_at IS NOT NULL AND other_at IS NOT NULL AND NOT by_network AND out_of_service_at IS NULL ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for gear that was replaced: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		problems = append(problems, pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			t, err := infrastructureService{s}.newTender(ctx, tx, org)
			if err != nil {
				return err
			}
			if err := t.giveOwnEntries(ctx); err != nil {
				return err
			}
			return t.tellThem(ctx)
		}))
	}
	return errors.Join(problems...)
}

// callOff takes back that other hardware is to get an entry of its own, because somebody has decided something else about the one that's set there: taken
// it out of service, set it again, deleted it, or said that it's a part of another one. What was written down of the other hardware isn't the old one's, so
// that goes as well. Whoever does any of this calls it before, in the same transaction.
func callOff(ctx context.Context, tx pgx.Tx, orgID, id string) error {
	const its = `FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND NOT d.by_network AND d.out_of_service_at IS NULL AND h.org_id = $1 AND h.infrastructure_device_id = $2`
	for _, sql := range []string{
		`DELETE FROM infrastructure_hardware h USING ` + strings.TrimPrefix(its, "FROM ") + ` AND d.other_at IS NOT NULL AND h.first_at = d.displaced_at`,
		`UPDATE infrastructure_hardware h SET part_since = NULL, part_serials = '{}', part_ports = '{}' ` + its + ` AND h.part_since IS NOT NULL`,
		`UPDATE infrastructure_devices SET displaced_at = NULL, other_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2 AND NOT by_network AND out_of_service_at IS NULL AND other_at IS NOT NULL`,
	} {
		if _, err := tx.Exec(ctx, sql, orgID, id); err != nil {
			return fmt.Errorf("taking back that other hardware gets an entry: %w", err)
		}
	}
	return nil
}

// predecessor is gear that somebody has set by hand, and other hardware has its place now. See stillSet in internal/ingest/by_hand.go.
type predecessor struct {
	id, name, eye, space string
	at                   netip.Addr
	// is, engine and since are what's there now, which engine has signed that, if one has, and when that was.
	is     hardware.Facts
	engine []byte
	since  time.Time
}

// giveOwnEntries gives other hardware at the address of gear that was set by hand an entry of its own.
func (t *tender) giveOwnEntries(ctx context.Context) error {
	// While Panoptes is updated, the version before can have taken it from its eye: that did so with all that's displaced. Then nobody knows for sure which one that was.
	// The login goes to none, and a person chooses one: the entry says that it needs somebody.
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, coalesce(d.poller_eye_id, ''), d.address_space_id, d.address, h.serial_numbers, h.port_macs, h.engine_id, h.first_at FROM infrastructure_devices d
			JOIN infrastructure_hardware h ON h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id AND h.first_at = d.displaced_at
		WHERE d.org_id = $1 AND d.other_at IS NOT NULL AND NOT d.by_network AND d.out_of_service_at IS NULL ORDER BY 1`, t.org)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (p predecessor, err error) {
		var macs []net.HardwareAddr
		err = row.Scan(&p.id, &p.name, &p.eye, &p.space, &p.at, &p.is.Serials, &macs, &p.engine, &p.since)
		p.is.Ports, p.at = macsOf(macs), p.at.Unmap()
		return p, err
	})
	if err != nil {
		return fmt.Errorf("looking for gear that was replaced: %w", err)
	}
	for _, p := range all {
		if err := t.alone(ctx, "giving other hardware an entry of its own", p.id, func(ctx context.Context) error { return t.succeed(ctx, p) }); err != nil {
			return err
		}
	}
	return nil
}

// succeed takes gear that was set by hand out of service, with its history, and has what's in its place read instead, just as somebody has set it: with
// the same name, site, eye and login. If that has been there before, it goes on with its own history. Two that take turns at one address are like that.
func (t *tender) succeed(ctx context.Context, p predecessor) error {
	var taken bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices o WHERE o.org_id = $1 AND o.address_space_id = $2 AND o.address = $3 AND o.infrastructure_device_id <> $4 AND `+inventory.InService("o")+`)`, t.org, p.space, p.at, p.id).Scan(&taken); err != nil {
		return fmt.Errorf("looking who's set where gear was replaced: %w", err)
	}
	if taken {
		return t.giveWay(ctx, p) // somebody has just set another one there, so that's the one that's read
	}
	id, back, err := t.wasThere(ctx, p)
	if err != nil {
		return err
	}
	if !back {
		id = db.NewID()
	}
	var now, copied, old []byte
	if err := t.tx.QueryRow(ctx, `SELECT credentials, login_copy, old_credentials FROM infrastructure_snmp WHERE org_id = $1 AND infrastructure_device_id = $2`, t.org, p.id).Scan(&now, &copied, &old); err != nil {
		return fmt.Errorf("reading how gear that was replaced is read: %w", err)
	}
	// The copy only says whether it still has the login as it's entered now, by its bytes. Nobody opens it.
	same := bytes.Equal(copied, now)
	for _, c := range []*[]byte{&now, &old} {
		if *c, err = t.sealedFor(*c, p.id, id); err != nil {
			return err
		}
	}
	if same {
		copied = now
	}

	if err := t.exec(ctx, "taking gear that was replaced out of service", `UPDATE infrastructure_devices SET out_of_service_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, p.id, t.at); err != nil {
		return err
	}
	for _, q := range []struct {
		what, sql string
		args      []any
	}{
		{"giving other hardware an entry", `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, name_by_hand)
			SELECT org_id, $3, name, address, site_id, address_space_id, nullif($4, ''), name_by_hand FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2
			ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET name = EXCLUDED.name, name_by_hand = EXCLUDED.name_by_hand, site_id = EXCLUDED.site_id, poller_eye_id = EXCLUDED.poller_eye_id, displaced_at = NULL, other_at = NULL, hand_over_at = NULL`, []any{p.eye}},
		{"forgetting how it was read before", `DELETE FROM infrastructure_snmp WHERE org_id = $1 AND infrastructure_device_id = $3 AND $2 <> $3`, nil},
		// Somebody who has said that it's asked for its neighbors although that could restart it meant the old one.
		{"having other hardware read", `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, port, profile, topology_every, fdb_every, neighbors_every, credentials, version, username, auth_protocol, priv_protocol,
				login_id, login_copy, login_since, login_change_id, login_changed_at, old_credentials, old_version, old_priv_protocol, approved_macs, address_approved_at, careful_neighbors, port_health, login_outdated, engine_id)
			SELECT org_id, $3, port, profile, topology_every, fdb_every, neighbors_every, $4, version, username, auth_protocol, priv_protocol,
				login_id, $5, login_since, login_change_id, login_changed_at, $6, old_version, old_priv_protocol, approved_macs, address_approved_at, CASE careful_neighbors WHEN 'never' THEN 'never' ELSE '' END, port_health, login_outdated, $7
			FROM infrastructure_snmp WHERE org_id = $1 AND infrastructure_device_id = $2`, []any{now, copied, old, p.engine}},
		{"forgetting its ports", `DELETE FROM port_overrides WHERE org_id = $1 AND infrastructure_device_id = $3 AND $2 <> $3`, nil},
		{"keeping what somebody has said of its ports", `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) SELECT org_id, $3, port, treat_as FROM port_overrides WHERE org_id = $1 AND infrastructure_device_id = $2`, nil},
		// Until now, that was written down with the old one. What has been there before knows more of itself than one reading.
		{"noting what other hardware is made of", `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, identity_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at)
			SELECT org_id, $3, first_at, last_at, identity_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 AND h.first_at = $4
				AND NOT EXISTS (SELECT 1 FROM infrastructure_hardware o WHERE o.org_id = $1 AND o.infrastructure_device_id = $3)`, []any{p.since}},
		{"keeping what the old one is made of", `DELETE FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2 AND first_at = $4 AND $3 <> $2`, []any{p.since}},
	} {
		if err := t.exec(ctx, q.what, q.sql, append([]any{p.id, id}, q.args...)...); err != nil {
			return err
		}
	}
	if err := t.keepVRFs(ctx, p.id, id); err != nil {
		return err
	}

	t.eyes[p.eye] = true
	details := map[string]any{"address": p.at.String()}
	if err := t.logged(ctx, logged{"switch.displaced", p.id, p.name, details}); err != nil {
		return err
	}
	action := "switch.added"
	if back {
		action = "switch.brought_back"
	}
	t.log.InfoContext(ctx, "other hardware is where somebody has set gear by hand, so it has an entry of its own", "infrastructure_device", p.id, "successor", id, "eye", p.eye, "was_there_before", back)
	return t.logged(ctx, logged{action, id, p.name, details})
}

// giveWay takes gear that was set by hand out of service, and other hardware doesn't get an entry.
func (t *tender) giveWay(ctx context.Context, p predecessor) error {
	for _, q := range []struct {
		what, sql string
		arg       any
	}{
		{"forgetting what other hardware is made of", `DELETE FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2 AND first_at = $3`, p.since},
		{"taking gear that was replaced out of service", `UPDATE infrastructure_devices SET out_of_service_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, t.at},
	} {
		if err := t.exec(ctx, q.what, q.sql, p.id, q.arg); err != nil {
			return err
		}
	}
	t.eyes[p.eye] = true
	return t.logged(ctx, logged{"switch.displaced", p.id, p.name, map[string]any{"address": p.at.String()}})
}

// wasThere returns the entry of the hardware that has the place of another one now, if it had that place before and had to go for the same reason.
func (t *tender) wasThere(ctx context.Context, p predecessor) (id string, found bool, err error) {
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, h.serial_numbers, h.port_macs FROM infrastructure_devices d
			JOIN LATERAL (SELECT * FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) h ON true
		WHERE d.org_id = $1 AND d.address_space_id = $2 AND d.address = $3 AND d.infrastructure_device_id <> $4 AND `+inventory.GivenWay("d")+`
			AND `+mayuse.NobodyDeleted("d")+` ORDER BY d.out_of_service_at DESC, 1`, t.org, p.space, p.at, p.id)
	var of string
	var was hardware.Facts
	var macs []net.HardwareAddr
	if _, err := pgx.ForEachRow(rows, []any{&of, &was.Serials, &macs}, func() error {
		if was.Ports = macsOf(macs); !found && hardware.CompareHere(was, p.is) == hardware.Same {
			id, found = of, true
		}
		return nil
	}); err != nil {
		return "", false, fmt.Errorf("looking whether other hardware was there before: %w", err)
	}
	return id, found, nil
}

// sealedFor seals the credentials of one device for another one. Each can only be opened with the ID of its device.
func (t *tender) sealedFor(sealed []byte, from, to string) ([]byte, error) {
	if len(sealed) == 0 {
		return nil, nil
	}
	c, err := t.access.OpenCredentials(sealed, t.org, from)
	if err != nil {
		return nil, fmt.Errorf("reading the login of gear that was replaced: %w", err)
	}
	if sealed, err = t.access.SealCredentials(c, t.org, to); err != nil {
		return nil, fmt.Errorf("encrypting the login of other hardware: %w", err)
	}
	return sealed, nil
}

// keepVRFs has the routing tables of one device read of another one, each as somebody has set it.
func (t *tender) keepVRFs(ctx context.Context, from, to string) error {
	if err := t.exec(ctx, "forgetting its VRFs", `DELETE FROM infrastructure_vrfs WHERE org_id = $1 AND infrastructure_device_id = $2`, to); err != nil {
		return err
	}
	rows, _ := t.tx.Query(ctx, `SELECT vrf, snmp_community FROM infrastructure_vrfs WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY vrf`, t.org, from)
	type table struct {
		Name      string
		Community []byte
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[table])
	if err != nil {
		return fmt.Errorf("reading the VRFs of gear that was replaced: %w", err)
	}
	for _, v := range all {
		if len(v.Community) > 0 {
			community, err := t.access.OpenCommunity(v.Community, t.org, from, v.Name)
			if err != nil {
				return fmt.Errorf("reading the login for a VRF: %w", err)
			}
			if v.Community, err = t.access.SealCommunity(community, t.org, to, v.Name); err != nil {
				return fmt.Errorf("encrypting the login for a VRF: %w", err)
			}
		}
		if err := t.exec(ctx, "keeping a VRF", `INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id, snmp_context, snmp_community)
			SELECT org_id, $3, vrf, address_space_id, snmp_context, $5 FROM infrastructure_vrfs WHERE org_id = $1 AND infrastructure_device_id = $2 AND vrf = $4`, from, to, v.Name, v.Community); err != nil {
			return err
		}
	}
	return nil
}
