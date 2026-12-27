package devices

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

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

// inDirectory returns what a directory says about a device, if it's certainly one of the computers there. Three things have to hold: the device
// says the computer's full name itself, with a build that fits the directory's, DNS leads from that name to this device, and the computer is
// enabled. A directory that's turned off says nothing. A name alone proves nothing, because anybody can give a laptop any name.
func inDirectory(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, services []classify.Service) (*classify.Directory, error) {
	said := callsItself(services)
	if len(said) == 0 || slices.ContainsFunc(said, func(c computer) bool { return c != said[0] }) {
		return nil, nil //nolint:nilnil // it says nothing, as most do, or one of its ports leads to another machine
	}
	rows, _ := tx.Query(ctx, `SELECT lower(c.dns_host_name), substring(c.os_version FROM '([0-9]{4,5})(?:\.[0-9]+)?\)?$')::int, c.os
		FROM directory_computers c JOIN directory_computer_sources d ON d.org_id = c.org_id AND d.source_id = c.source_id
		WHERE c.org_id = $1 AND d.enabled AND c.gone_at IS NULL AND c.disabled IS FALSE AND c.is_windows AND c.os_version ~ '[0-9]{4,5}(\.[0-9]+)?\)?$' AND `+OnlyOnce+`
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
