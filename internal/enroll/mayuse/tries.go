package mayuse

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Try is a login that an eye tries on something in a management network, to find out which device it is.
type Try struct {
	ID, Eye, LoginID, Space, NetworkID string
	At                                 netip.Addr
	// Engine is the only one that gets anything signed. It's the one that has answered the question for it.
	Engine []byte
	Asked
	// Made is when it began.
	Made time.Time
	// Stale says that somebody has entered other credentials for the login since.
	Stale bool
	// SingleApproved says that the address, or the device with an open binding there, is read as a single device
	// (printer, battery backup or storage box).
	SingleApproved bool
	// Elsewhere says that the eye is in another network than before.
	Elsewhere bool
}

// ReadWell is an SQL condition: the login of the device d works, by what its eye has read last. What a device is comes first and every hour, so
// that's what counts. When one can't be read any more, the eye only says so of the table that was due, and all others stay as they were. So it
// doesn't work either once something has turned the login down since, or once nothing has worked for an hour. A single large table that takes
// too long says nothing.
const ReadWell = `EXISTS (SELECT 1 FROM collection_coverage c WHERE c.org_id = d.org_id AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND c.eye_id = d.poller_eye_id AND c.method = 'snmp_system' AND c.last_ok
	AND NOT EXISTS (SELECT 1 FROM collection_coverage f, LATERAL (SELECT max(coalesce(g.last_ok_started_at, CASE WHEN g.last_ok THEN g.last_started_at END)) AS at FROM collection_coverage g
			WHERE g.org_id = f.org_id AND g.target_kind = 'device' AND g.target = f.target AND g.eye_id = f.eye_id) worked
		WHERE f.org_id = c.org_id AND f.target_kind = 'device' AND f.target = c.target AND f.eye_id = c.eye_id AND NOT f.last_ok
			AND (split_part(f.last_error, ':', 1) IN ('auth', 'other_device') AND f.last_started_at > worked.at OR split_part(f.last_error, ':', 1) = 'timeout' AND f.last_started_at > worked.at + interval '1 hour')))`

// worked is an SQL expression: when the eye of the device d last read anything there.
const worked = `(SELECT max(coalesce(g.last_ok_started_at, CASE WHEN g.last_ok THEN g.last_started_at END)) FROM collection_coverage g
	WHERE g.org_id = d.org_id AND g.target_kind = 'device' AND g.target = d.infrastructure_device_id AND g.eye_id = d.poller_eye_id)`

// NotTurnedDown is an SQL condition: the login of the device d has worked there, and nothing has turned it down since. Unlike with ReadWell, it can be
// silent: whoever is off for a day would otherwise not be asked any more once it's back.
const NotTurnedDown = `EXISTS (SELECT 1 FROM (SELECT ` + worked + ` AS at) w WHERE w.at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM collection_coverage f
	WHERE f.org_id = d.org_id AND f.target_kind = 'device' AND f.target = d.infrastructure_device_id AND f.eye_id = d.poller_eye_id AND NOT f.last_ok
		AND split_part(f.last_error, ':', 1) IN ('auth', 'other_device') AND f.last_started_at > w.at))`

// NotDeleted is an SQL condition: the entry d in the settings isn't one that somebody has deleted, and that a restore has brought back. Whoever has added
// the same hardware again since has made another one, and that counts.
const NotDeleted = `NOT EXISTS (SELECT 1 FROM deleted_gear dg WHERE dg.org_id = d.org_id AND dg.records && ARRAY[d.infrastructure_device_id] AND d.created_at <= dg.deleted_at)`

// ReaderOfGear ties a login to the eye that already reads manually configured gear
// with it. The caller supplies the management network m and the organization. The device is d, with its row s.
// While its login is being changed, what's read well there is read with the old one, and says nothing for the new one.
func ReaderOfGear(org string) string {
	return ` FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
    WHERE d.org_id = ` + org + ` AND d.address_space_id = m.address_space_id AND d.address <<= m.cidr
    AND ` + SetUp("d") + ` AND NOT d.network_withdrawn AND d.poller_eye_id IS NOT NULL
    AND d.out_of_service_at IS NULL AND d.same_as IS NULL AND d.displaced_at IS NULL
    AND s.login_copy = s.credentials AND s.login_change_id IS NULL AND s.withheld = '' AND s.port = 161
    AND NOT EXISTS (SELECT 1 FROM device_types y WHERE y.org_id=d.org_id AND y.device_id=coalesce(d.device_id,
        (SELECT b.device_id FROM bindings b WHERE b.org_id=d.org_id AND b.address_space_id=d.address_space_id AND b.ip=d.address AND b.closed_at IS NULL AND NOT b.contested LIMIT 1))
        AND ` + KnownOther("y") + `)
    AND m.cidr <<= (SELECT r.cidr FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.cidr >>= d.address ORDER BY masklen(r.cidr) DESC LIMIT 1)
    -- For a few that all the rest is true of. As a condition of its own, Postgres would start with it, for every device that's read.
    AND ` + NotDeleted + ` AND (SELECT ` + ReadWell + `)`
}

// Tries returns the ones that an eye makes now, or those of all eyes if eyeID is empty. May says whether each may go on.
func Tries(ctx context.Context, q db.Querier, orgID, eyeID string) ([]Try, error) {
	rows, _ := q.Query(ctx, `
		SELECT t.try_id, t.eye_id, t.login_id, t.address_space_id, t.management_network_id, t.ip, t.engine_id, t.made_at, t.pressed, l.entered_at <> t.login_entered_at,
			-- The MAC address of a device that's read elsewhere is that one's, and only says that this was deleted if that one was. Its SNMPv3
			-- engine still answered here.
			EXISTS (SELECT 1 FROM gear_deleted($1, t.address_space_id, t.ip, CASE WHEN t.trace_of IS NULL THEN t.mac END, t.engine_id, '{}', '{}', t.trace_of)),
			l.version = 'v3', l.priv_protocol NOT IN ('', 'none'), m.left_alone_at IS NOT NULL,
            NOT m.by_itself OR EXISTS (SELECT 1 `+ReaderOfGear("$1")+` AND d.poller_eye_id = t.eye_id AND s.login_id = t.login_id),
			EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = t.eye_id AND k.revoked_at IS NULL AND k.approved),
			EXISTS (SELECT 1 FROM eye_addresses o WHERE o.org_id = $1 AND o.eye_id = t.eye_id), `+
		aboutAddress("t.address_space_id", "t.ip")+`, `+inNetwork("t.address_space_id", "t.ip", "t.eye_id", "t.login_id")+`,
			EXISTS (SELECT 1 FROM single_approvals sa WHERE sa.org_id = $1
				AND ((sa.address_space_id = t.address_space_id AND sa.ip = t.ip)
					OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = t.address_space_id AND b.ip = t.ip AND b.closed_at IS NULL AND b.device_id = sa.device_id))),
			`+Elsewhere("$1", "t.eye_id")+`
		FROM gear_tries t JOIN snmp_logins l USING (org_id, login_id) JOIN management_networks m USING (org_id, management_network_id)
		WHERE t.org_id = $1 AND t.state = 'trying' AND ($2 = '' OR t.eye_id = $2) ORDER BY t.try_id COLLATE "C"`, orgID, eyeID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Try, error) {
		var t Try
		var v3, encrypted, in, paired bool
		var n Network
		t.Port = Port
		if err := row.Scan(slices.Concat(
			[]any{&t.ID, &t.Eye, &t.LoginID, &t.Space, &t.NetworkID, &t.At, &t.Engine, &t.Made, &t.Pressed, &t.Stale, &t.Deleted, &v3, &encrypted, &t.LeftAlone, &paired, &t.EyeLetIn, &t.EyeSaysWhere},
			aboutAddressDest(&t.Asked),
			[]any{&in, &n.HasLogin, &n.HasEye, &t.SingleApproved, &t.Elsewhere},
		)...); err != nil {
			return t, err
		}
		t.At = t.At.Unmap()
		// Without a press, something strong has said that it's gear when it began, which is minutes ago.
		t.Marked = !t.Pressed
		switch {
		case !v3:
			t.Login = V2C
		case !encrypted:
			t.Login = V3Open
		default:
			t.Login = V3
		}
		if in {
			n.HasEye = n.HasEye && paired
			t.Network = &n
		}
		return t, nil
	})
	if err != nil {
		return nil, fmt.Errorf("mayuse: reading what speaks for the tries of eye %s: %w", eyeID, err)
	}
	return list, nil
}

// MayTry is May for a try. This is only for SNMPv3 with encryption: nobody has pressed for a MAC address here, which every
// community string takes.
func MayTry(t Try) Reason {
	if t.Elsewhere {
		return AnotherNetwork
	}
	if t.Login == V2C {
		return V2CWaits
	}
	return May(t.Asked)
}
