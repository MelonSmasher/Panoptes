package devices

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// These are the parts of queries that lead from a computer in a directory to its device. Package api shows that, and here it's one of three
// things that have to hold before a directory's word counts.

// OnlyOnce leaves out a computer c that another directory of the list has too, and knows better. That's one that's read and works, then
// one where it's still there, then the one that was read later. So it's there once if it moves from one base to another, or if two of them
// overlap, and a directory that nobody reads any more doesn't keep it alive.
const OnlyOnce = `NOT EXISTS (SELECT 1 FROM directory_computers o
	JOIN directory_computer_sources os ON os.org_id = o.org_id AND os.source_id = o.source_id JOIN directory_computer_sources cs ON cs.org_id = c.org_id AND cs.source_id = c.source_id
	WHERE o.org_id = c.org_id AND o.object_id = c.object_id AND o.source_id <> c.source_id
		AND (os.enabled AND os.failing_since IS NULL, o.gone_at IS NULL, o.last_read_at, o.source_id) > (cs.enabled AND cs.failing_since IS NULL, c.gone_at IS NULL, c.last_read_at, c.source_id))`

// ProbablyItsDevice is the device that's probably a computer c, by the same rules as for one that has signed in to the network: where it was last, and none if another
// computer was there since it first came, or within two weeks, or if another one has signed in there with its own account.
const ProbablyItsDevice = foundAt + `
		AND NOT EXISTS (SELECT 1 FROM directory_computer_places o WHERE o.org_id = c.org_id AND o.mac = x.mac AND o.object_id <> c.object_id
			AND (o.last_at >= x.first_at OR o.last_at > $8::timestamptz - interval '14 days'))
		AND NOT EXISTS (SELECT 1 FROM signin_seen o WHERE o.org_id = c.org_id AND o.mac = x.mac AND o.kind = 'computer' AND o.identity_key <> c.object_sid
			AND o.last_at > $8::timestamptz - interval '14 days')` + last

// whereItIs is the device at which a computer c was found last, whoever else was there. It only counts for a device that says right now which
// computer it is: then it doesn't matter who had its adapter before, or which name it had.
const whereItIs = foundAt + last

const (
	foundAt = `coalesce((SELECT ` + TheOne + ` FROM (SELECT (` + TheDeviceAt
	last    = `) AS device
	FROM (SELECT s.mac, s.first_at, s.last_at, max(s.last_at) OVER () AS newest FROM directory_computer_places s WHERE s.org_id = c.org_id AND s.object_id = c.object_id AND s.ended_at IS NULL
		AND c.disabled IS NOT TRUE AND c.gone_at IS NULL) x WHERE x.last_at = x.newest) y), '')`
)

// TheOne is the device of all rows y, if it's one and the same for each of them.
const TheOne = `CASE WHEN count(y.device) = count(*) AND count(DISTINCT y.device) = 1 THEN min(y.device) END`

// TheDeviceAt begins a query for the one device with the MAC address x.mac, if that's neither a visitor nor hidden.
const TheDeviceAt = `SELECT min(m.device_id) FROM device_macs m WHERE m.org_id = c.org_id AND m.mac = x.mac
		HAVING count(DISTINCT m.device_id) = 1 AND bool_and(NOT is_visitor(m.org_id, m.device_id)
			AND EXISTS (SELECT 1 FROM devices v WHERE v.org_id = m.org_id AND v.device_id = m.device_id AND v.status NOT IN ('retired', 'merged')))`

var (
	// fullName is in what SMB and RDP say before a login, on a line of its own.
	fullName = regexp.MustCompile(`(?m)^dns name: ([^\n]+)$`)
	ownBuild = regexp.MustCompile(`^Windows \d+\.\d+\.(\d+)$`)
)

// computer is what a device calls itself before a login: its full name, in lower case, and the build that its Windows says there, which can be
// lower than its own.
type computer struct {
	name  string
	build int
}

// callsItself returns what a device says over SMB and RDP. A name without a domain is none, because another domain can have it too.
func callsItself(services []classify.Service) (all []computer) {
	for _, s := range services {
		name, build := fullName.FindStringSubmatch(s.Text), ownBuild.FindStringSubmatch(s.OS)
		if s.Behind || s.Protocol != "smb" && s.Protocol != "rdp" || name == nil || build == nil {
			continue
		}
		c := computer{name: strings.ToLower(strings.TrimRight(strings.TrimSpace(name[1]), "."))}
		c.build, _ = strconv.Atoi(build[1])
		if strings.Contains(c.name, ".") {
			all = append(all, c)
		}
	}
	return all
}

const (
	// itsBuild is the build of the Windows that a computer c has: 26100 of "10.0 (26100)".
	itsBuild = `substring(c.os_version FROM '([0-9]{4,5})(?:\.[0-9]+)?\)?$')::int`
	// itsWordCounts is whether a directory d can say which Windows a computer c has.
	itsWordCounts = `d.enabled AND c.gone_at IS NULL AND c.disabled IS FALSE AND c.is_windows AND c.os_version ~ '[0-9]{4,5}(\.[0-9]+)?\)?$' AND ` + OnlyOnce
)

// inDirectory returns what a directory says about a device, if it's certainly one of the computers there. Three things have to hold: the device
// says the computer's full name itself, with a build that fits the directory's, DNS leads from that name to this device, and the computer is
// enabled. A directory that's turned off says nothing. A name alone proves nothing, because anybody can give a laptop any name.
func inDirectory(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, services []classify.Service) (*classify.Directory, error) {
	said := callsItself(services)
	if len(said) == 0 || slices.ContainsFunc(said, func(c computer) bool { return c != said[0] }) {
		return nil, nil //nolint:nilnil // it says nothing, as most do, or one of its ports leads to another machine
	}
	rows, _ := tx.Query(ctx, `SELECT lower(c.dns_host_name), `+itsBuild+`, c.os
		FROM directory_computers c JOIN directory_computer_sources d ON d.org_id = c.org_id AND d.source_id = c.source_id
		WHERE c.org_id = $1 AND `+itsWordCounts+`
			AND c.object_id IN (SELECT x.object_id FROM directory_computer_places x JOIN device_macs m ON m.org_id = x.org_id AND m.mac = x.mac
				WHERE x.org_id = $1 AND x.ended_at IS NULL AND m.device_id = $2)
			AND `+whereItIs+` = $2`, org, id)
	var out []classify.Directory
	var c computer
	var system string
	if _, err := pgx.ForEachRow(rows, []any{&c.name, &c.build, &system}, func() error {
		if c.name == said[0].name && classify.CanHaveBuild(said[0].build, c.build) {
			out = append(out, classify.Directory{System: system, Build: c.build})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what a directory says about it: %w", err)
	}
	if len(out) != 1 {
		return nil, nil //nolint:nilnil // two of them would be two computers
	}
	return &out[0], nil
}

const (
	// signInCounts is how much later than its last sign-in a device can be seen and still count as that computer. One that's off keeps it.
	signInCounts = 30 * 24 * time.Hour
	// anotherSignIn is for how long nobody can tell which computer it is if another one has signed in there, as at a dock.
	anotherSignIn = 14 * 24 * time.Hour
	// mostDevices is on how many devices a computer can have signed in within signInCounts: by cable, over Wi-Fi and at a dock of its own.
	mostDevices = 3
	// signInAhead is how much later than now a sign-in can say that it was, as in package whose.
	signInAhead = 15 * time.Minute
)

// bySignIn returns what a directory says about a device that has signed in to the network with the account of one of its computers. The sign-in
// server and the directory have the same permanent ID for that account, so nobody has to compare names. Only the computer knows the password or
// has the certificate. Unlike a name, that's proof, if somebody has checked it: see proven in package nps.
//
// This only goes by signin_seen, which the hourly run writes, and not by the days, which can be newer. Whatever is in signin_seen puts the devices
// into the queue as it comes and as it goes, so nothing counts that nobody would take back. The function same_computers in the database knows
// which devices that are, because each one of an account counts for the others.
//
// These are three questions and not one, each by an index. In one, without statistics as in a new installation, Postgres goes through the whole
// directory for each device: that took a second for 10,000 computers. For the same reason, the kind of a sign-in is only looked at once it's found
// by its MAC address.
func bySignIn(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, now time.Time) (*classify.Directory, error) {
	fail := func(err error) (*classify.Directory, error) {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil //nolint:nilnil // it has never signed in, or not for long, or the directory doesn't know it
		}
		return nil, fmt.Errorf("reading what a directory says about the computer that signed in on it: %w", err)
	}
	var d classify.Directory
	var account string
	if err := tx.QueryRow(ctx, `
		WITH here AS MATERIALIZED (
			SELECT s.identity_key, max(s.last_at) AS last_at, max(s.proven_at) AS proven_at
			FROM device_macs m CROSS JOIN LATERAL (SELECT * FROM signin_seen WHERE org_id = m.org_id AND mac = m.mac OFFSET 0) s
			WHERE m.org_id = $1 AND m.device_id = $2 AND s.kind = 'computer' AND s.identity_key <> '' AND s.last_at <= $3::timestamptz + $4::interval
				AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.device_id <> m.device_id)
			GROUP BY s.identity_key)
		SELECT x.identity_key, x.proven_at FROM here x
		WHERE x.proven_at >= (SELECT last_seen FROM devices WHERE org_id = $1 AND device_id = $2) - $5::interval AND NOT is_visitor($1, $2)
			AND NOT EXISTS (SELECT 1 FROM here o WHERE o.identity_key <> x.identity_key AND o.last_at > x.proven_at - $6::interval)`,
		org, id, now, signInAhead, signInCounts, anotherSignIn).Scan(&account, &d.SignedInAt); err != nil {
		return fail(err)
	}
	// Of two copies of a directory, nobody knows which one is right.
	if err := tx.QueryRow(ctx, `
		SELECT c.os, `+itsBuild+` FROM directory_computers c JOIN directory_computer_sources d ON d.org_id = c.org_id AND d.source_id = c.source_id
		WHERE c.org_id = $1 AND c.object_sid = $2 AND c.object_sid <> '' AND `+itsWordCounts+`
			AND NOT EXISTS (SELECT 1 FROM directory_computers o JOIN directory_computer_sources os ON os.org_id = o.org_id AND os.source_id = o.source_id
				WHERE o.org_id = $1 AND o.object_sid = $2 AND o.object_sid <> '' AND o.object_id <> c.object_id AND o.gone_at IS NULL AND os.enabled)`, org, account).Scan(&d.System, &d.Build); err != nil {
		return fail(err)
	}
	// A copy of a computer has its account, too. A dock that others use as well isn't one.
	var on int
	if err := tx.QueryRow(ctx, `
		SELECT count(DISTINCT m.device_id) FROM signin_seen s CROSS JOIN LATERAL (SELECT device_id FROM device_macs WHERE org_id = s.org_id AND mac = s.mac OFFSET 0) m
		WHERE s.org_id = $1 AND s.kind = 'computer' AND s.identity_key = $2 AND s.last_at > $3::timestamptz - $4::interval
			AND NOT EXISTS (SELECT 1 FROM (SELECT * FROM signin_seen WHERE org_id = s.org_id AND mac = s.mac OFFSET 0) o
				WHERE o.kind = 'computer' AND o.identity_key <> s.identity_key AND o.last_at > $3::timestamptz - $4::interval)`, org, account, d.SignedInAt, signInCounts).Scan(&on); err != nil {
		return fail(err)
	}
	if on > mostDevices {
		return nil, nil //nolint:nilnil // nobody knows which one is the computer
	}
	return &d, nil
}

// later returns the later one of two times.
func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
