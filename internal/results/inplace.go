package results

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// AnsweredInPlace is a port of a device that may be answered by something in between.
type AnsweredInPlace struct {
	SpaceID, SpaceName string
	IP                 netip.Addr
	Transport          string
	// Port is zero for every TCP port that takes connections and says nothing.
	Port int
	// Protocol is what it speaks, or empty if that isn't known.
	Protocol    string
	Since, Last time.Time
	// Listed: the port is still among the device's, because it was the device's before, or something else was there. It
	// can't be checked since Since.
	Listed bool
}

// AnswersInPlace returns the ports at a device's addresses that may be answered by something in between.
func AnswersInPlace(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) ([]AnsweredInPlace, error) {
	rows, _ := q.Query(ctx, `
		SELECT s.address_space_id, max(a.name), s.ip, s.transport, s.port, max(s.protocol), min(s.first_at), max(s.last_at),
			bool_or(EXISTS (SELECT 1 FROM active_services o WHERE o.org_id = b.org_id AND o.address_space_id = b.address_space_id AND o.ip = b.ip AND o.generation = b.generation
				AND o.transport = s.transport AND o.port = s.port))
		FROM bindings b JOIN stand_ins s USING (org_id, address_space_id, ip) JOIN address_spaces a USING (org_id, address_space_id)
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL AND NOT b.contested AND s.over_job IS NULL
		GROUP BY s.address_space_id, s.ip, s.transport, s.port ORDER BY s.port, s.transport, s.ip, s.address_space_id LIMIT 200`, org, device)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (a AnsweredInPlace, err error) {
		err = row.Scan(&a.SpaceID, &a.SpaceName, &a.IP, &a.Transport, &a.Port, &a.Protocol, &a.Since, &a.Last, &a.Listed)
		a.IP = a.IP.Unmap()
		return a, err
	})
	if err != nil {
		return nil, fmt.Errorf("results: reading what's answered in place of device %s: %w", device, err)
	}
	return list, nil
}

// AnswersForNetwork is a port that something answers for a network whose router a device is.
type AnswersForNetwork struct {
	Network   netip.Prefix
	Transport string
	Port      int
	Protocol  string
	// Addresses is at how many addresses of devices that was found.
	Addresses   int
	Since, Last time.Time
}

// MayAnswerFor returns what's answered in place of the devices in the networks of a router. It may be the router that
// does it, or something else on the way there. For any other device, there's nothing.
func MayAnswerFor(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) ([]AnswersForNetwork, error) {
	rows, _ := q.Query(ctx, `
		WITH own AS (
			SELECT address_space_id, ip FROM bindings WHERE org_id = $1 AND device_id = $2 AND closed_at IS NULL
			UNION SELECT a.address_space_id, a.ip FROM infrastructure_devices i JOIN infrastructure_addresses a USING (org_id, infrastructure_device_id) WHERE i.org_id = $1 AND i.device_id = $2)
		SELECT o.address_space_id, o.ip FROM own o WHERE `+router("$1", "o.address_space_id", "$2", "o.ip")+` ORDER BY 1, 2`, org, device)
	type address struct {
		Space string
		IP    netip.Addr
	}
	own, err := pgx.CollectRows(rows, pgx.RowToStructByPos[address])
	if err != nil {
		return nil, fmt.Errorf("results: reading the networks of device %s: %w", device, err)
	}
	type network struct {
		space string
		net   netip.Prefix
	}
	known, done := map[string]*networks{}, map[network]bool{}
	var list []AnswersForNetwork
	for _, o := range own {
		if known[o.Space] == nil {
			if known[o.Space], err = readNetworks(ctx, q, string(org), o.Space); err != nil {
				return nil, err
			}
		}
		n := network{o.Space, known[o.Space].around(o.IP.Unmap())}
		if done[n] || len(done) == maxAnswered {
			continue
		}
		done[n] = true
		first, last := ends(n.net)
		rows, _ := q.Query(ctx, `
			SELECT $3::cidr, transport, port, max(protocol), count(DISTINCT ip), min(first_at), max(last_at) FROM stand_ins
			WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $4 AND $5 AND NOT ip <<= ANY($6::cidr[]) AND over_job IS NULL GROUP BY transport, port`,
			org, o.Space, n.net, first, last, known[o.Space].inside(n.net))
		here, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AnswersForNetwork])
		if err != nil {
			return nil, fmt.Errorf("results: reading what's answered in the networks of device %s: %w", device, err)
		}
		list = append(list, here...)
	}
	slices.SortStableFunc(list, func(a, b AnswersForNetwork) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Transport, b.Transport), a.Network.Addr().Compare(b.Network.Addr()))
	})
	return list[:min(len(list), maxAnswered)], nil
}

// maxAnswered is how many of a router's networks are looked at, and how much is said about them.
const maxAnswered = 200

// OwnPort is a port that somebody has said is really the device's, though it can't be told from outside.
type OwnPort struct {
	Transport string
	Port      int
	By        string // a user's ID
	At        time.Time
}

// OwnPorts returns what people have said about a device's ports.
func OwnPorts(ctx context.Context, q db.Querier, org identity.OrgID, device identity.DeviceID) ([]OwnPort, error) {
	rows, _ := q.Query(ctx, `SELECT DISTINCT ON (port, transport) transport, port, said_by, said_at FROM own_ports WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
		ORDER BY port, transport, said_at DESC`, org, device)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[OwnPort])
	if err != nil {
		return nil, fmt.Errorf("results: reading what people have said about the ports of device %s: %w", device, err)
	}
	return list, nil
}

// maxOwnPorts is how many ports people can say that of.
const maxOwnPorts = 100

// ErrTooManyPorts means that people have said enough about the ports of a device.
var ErrTooManyPorts = errors.New("that's been said about too many ports of this device")

// SetOwnPort says that a port really is the device's, or takes that back. From the next scan on, it isn't compared, or
// is again. It reports whether that changes anything.
func SetOwnPort(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, transport string, port uint16, own bool, by string, now time.Time) (bool, error) {
	// So that two changes take turns.
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, org, device); err != nil {
		return false, fmt.Errorf("results: %w", err)
	}
	have, err := OwnPorts(ctx, tx, org, device)
	if err != nil {
		return false, err
	}
	said := false
	for _, p := range have {
		said = said || p.Transport == transport && p.Port == int(port)
	}
	switch {
	case said == own:
		return false, nil
	case own && len(have) >= maxOwnPorts:
		return false, ErrTooManyPorts
	case own:
		_, err = tx.Exec(ctx, `INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at) VALUES ($1, $2, $3, $4, $5, $6)`, org, device, transport, port, by, now)
	default:
		_, err = tx.Exec(ctx, `DELETE FROM own_ports WHERE org_id = $1 AND `+isDevice("device_id", "$2")+` AND transport = $3 AND port = $4`, org, device, transport, port)
	}
	if err != nil {
		return false, fmt.Errorf("results: writing whose port %d of device %s is: %w", port, device, err)
	}
	return true, nil
}
