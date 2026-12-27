package keepaway

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/results"
)

// These kinds are about no single address: networks for visitors, what holds for all devices, and where a worker is for.

const ofVisitors = `jsonb_to_record($3::jsonb) x (space text, cidr cidr, vlans integer[], scan boolean, names boolean, marked timestamptz)`

// visitorNetworks are those where nobody is scanned, unless somebody has said so.
var visitorNetworks = kind{
	name: "networks for visitors", rules: visitorRules, place: []string{"space", "cidr"}, says: []string{"visitor_network.marked", "visitor_network.changed"}, takes: []string{"visitor_network.unmarked"},
	matters: []string{"vlans", "scan", "names"},
	called:  func(_ string, is map[string]any) string { return calledBy(is["cidr"], nil) },
	// Whoever is there is scanned now.
	missed: func(is map[string]any) bool { return is["scan"] == false },
	read: `SELECT visitor_network_id, jsonb_build_object('space', address_space_id, 'cidr', cidr, 'vlans', vlans, 'scan', scan, 'names', ask_names, 'marked', marked_at)
		FROM visitor_networks WHERE org_id = $1 AND removed_at IS NULL`,
	// Ingest makes ordinary devices of its visitors, and deletes the row then.
	remove: []string{`UPDATE visitor_networks SET removed_at = now() WHERE org_id = $1 AND visitor_network_id = $2 AND removed_at IS NULL`},
	// Those who are there are gone through again, as in the api: with other VLANs, somebody else can be a visitor.
	change: []string{`UPDATE visitor_networks v SET vlans = coalesce(x.vlans, v.vlans), scan = coalesce(x.scan, v.scan), ask_names = coalesce(x.names, v.ask_names), reviewed_at = CASE WHEN v.vlans = coalesce(x.vlans, v.vlans) THEN v.reviewed_at END
		FROM ` + ofVisitors + ` WHERE v.org_id = $1 AND v.visitor_network_id = $2`},
	// Nobody can mark one inside of another one. So if there are two after a restore, one of them is from before. The smaller one counts for whoever is
	// there, so it never allows more than the one around it.
	add: []string{
		`DELETE FROM visitor_networks WHERE org_id = $1 AND visitor_network_id = $2 AND removed_at IS NOT NULL`, // ingest was about to do that
		`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, vlans, scan, ask_names, marked_at)
			SELECT $1, $2, x.space, x.cidr, coalesce(x.vlans, '{}'), coalesce(x.scan AND o.scan, false), coalesce(x.names AND o.names, false), coalesce(x.marked, now()) FROM ` + ofVisitors + `,
				(SELECT coalesce(bool_and(v.scan), true) AS scan, coalesce(bool_and(v.ask_names), true) AS names FROM visitor_networks v, ` + ofVisitors + `
					WHERE v.org_id = $1 AND v.address_space_id = x.space AND v.cidr >> x.cidr AND v.removed_at IS NULL) o
			WHERE EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.space) ON CONFLICT DO NOTHING`,
		`UPDATE visitor_networks v SET scan = v.scan AND coalesce(x.scan, false), ask_names = v.ask_names AND coalesce(x.names, false) FROM ` + ofVisitors + `
			WHERE v.org_id = $1 AND v.visitor_network_id <> $2 AND v.address_space_id = x.space AND v.cidr << x.cidr AND v.removed_at IS NULL
				AND EXISTS (SELECT 1 FROM visitor_networks o WHERE o.org_id = $1 AND o.visitor_network_id = $2 AND o.removed_at IS NULL)`,
	},
}

// everyPort is whether every TCP port is tried. Only a no comes back: a yes is one to what the page has said, so somebody has to say it again.
var everyPort = kind{
	name: "every port", rules: everyPortRules, whole: wholeEveryPort, stays: true, says: []string{"installation.whole_blocks_changed"}, matters: []string{"on"},
	called: func(string, map[string]any) string { return "every TCP port of all devices" },
	why:    func(_, _ map[string]any) string { return "somebody has to turn that on again" },
	read:   `SELECT org_id, jsonb_build_object('on', whole_blocks) FROM organizations WHERE org_id = $1`,
	does: func(ctx context.Context, tx pgx.Tx, org, _ string, raw json.RawMessage) (bool, error) {
		is := fields(raw)
		if is["on"] != false {
			return false, nil
		}
		// In the order of the api: the old choice for single devices, all ports at once, mustn't come back once this is off.
		if err := results.ForgetFullScans(ctx, tx, identity.OrgID(org)); err != nil {
			return false, err
		}
		return true, results.SetWholeBlocks(ctx, tx, identity.OrgID(org), false, time.Now())
	},
}

// cameraPictures is whether pictures of cameras are taken, where nobody has said anything about a single one.
var cameraPictures = kind{
	name: "pictures of cameras", rules: cameraRules, whole: wholeCameras, stays: true, says: []string{"camera_pictures.on", "camera_pictures.off"}, matters: []string{"allowed"},
	called: func(string, map[string]any) string { return "pictures of all cameras" },
	read:   `SELECT 'cameras', jsonb_build_object('allowed', allowed, 'by', said_by, 'at', said_at) FROM picture_settings WHERE org_id = $1 AND kind = 'camera'`,
	does: func(ctx context.Context, tx pgx.Tx, org, _ string, raw json.RawMessage) (bool, error) {
		is := fields(raw)
		allowed := is["allowed"] == true
		by, _ := is["by"].(string)
		at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(is["at"]))
		if err != nil && allowed {
			return false, fmt.Errorf("%w: %w", errNoSense, err)
		} else if err != nil { // a no counts, whenever that was
			at = time.Now()
		}
		// If somebody has turned that off, the devices don't refer to pictures any more either. The pictures themselves are in no backup.
		_, devices, err := results.AllowAllCameras(ctx, tx, identity.OrgID(org), allowed, by, at)
		if err != nil {
			return false, err
		}
		if _, err := tx.Exec(ctx, `UPDATE picture_settings SET said_by = $2, said_at = $3 WHERE org_id = $1 AND kind = 'camera'`, org, by, at); err != nil {
			return false, err
		}
		return true, searchAgain(ctx, tx, org, devices)
	},
}

// searchAgain has these devices written to the search index anew, in case it's not made anew as a whole.
func searchAgain(ctx context.Context, tx pgx.Tx, org string, devices []identity.DeviceID) error {
	if len(devices) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE devices SET version = version + 1 WHERE org_id = $1 AND device_id = ANY ($2)`, org, devices); err != nil {
		return err
	}
	var out outbox.Batch
	for _, d := range devices {
		out.IndexDevice(org, string(d))
	}
	return out.Write(ctx, tx)
}

const (
	ofWorker = `jsonb_to_record($3::jsonb) x (spaces jsonb, sites jsonb, choice text)`
	// placed says that the worker can be at the sites that x has. One without any is for everything, so if the backup knows none of them, it stays
	// where it was.
	placed = `(x.sites = '[]' OR EXISTS (SELECT 1 FROM sites s WHERE s.org_id = $1 AND x.sites ? s.site_id))`
)

// workerPlaces are the address spaces and the sites that a worker is for.
var workerPlaces = kind{
	name: "where workers are for", rules: workerRules, whole: wholeWorker, stays: true, says: []string{"worker.changed"}, matters: []string{"spaces", "sites"},
	called: func(_ string, is map[string]any) string {
		if spaces, says := is["spaces"].([]any); says && len(spaces) == 0 {
			return calledBy(is["name"], "it scans nothing until somebody says where")
		}
		return calledBy(is["name"], nil)
	},
	why: func(is, as map[string]any) string {
		if spaces, _ := as["spaces"].([]any); len(spaces) == 0 {
			return "the backup doesn't know where it's for by now, so it scans nothing until somebody says where"
		}
		if !within(is["sites"], as["sites"]) {
			return "the backup doesn't know all of its sites"
		}
		return "the backup doesn't know all of its address spaces"
	},
	read: `SELECT worker_id, jsonb_build_object('name', name, 'choice', site_choice,
			'spaces', (SELECT coalesce(jsonb_agg(a.address_space_id ORDER BY a.address_space_id), '[]') FROM worker_address_spaces a WHERE a.org_id = w.org_id AND a.worker_id = w.worker_id),
			'sites', (SELECT coalesce(jsonb_agg(s.site_id ORDER BY s.site_id), '[]') FROM worker_sites s WHERE s.org_id = w.org_id AND s.worker_id = w.worker_id))
		FROM workers w WHERE org_id = $1`,
	change: []string{
		// If somebody has moved it to a site that the backup doesn't know, nobody wants it at the ones from before. It would find another one by itself if
		// nobody had chosen that.
		`DELETE FROM worker_address_spaces a USING ` + ofWorker + ` WHERE a.org_id = $1 AND a.worker_id = $2 AND (NOT x.spaces ? a.address_space_id OR x.choice = 'people' AND NOT ` + placed + `)`,
		// Where it stays at its sites from before, it gets no other address spaces: together, that could be more than it can listen for.
		`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) SELECT $1, $2, a.address_space_id FROM ` + ofWorker + `, address_spaces a WHERE a.org_id = $1 AND x.spaces ? a.address_space_id AND ` + placed + ` ON CONFLICT DO NOTHING`,
		`UPDATE workers w SET site_choice = coalesce(x.choice, w.site_choice) FROM ` + ofWorker + ` WHERE w.org_id = $1 AND w.worker_id = $2 AND ` + placed,
		`DELETE FROM worker_sites l USING ` + ofWorker + ` WHERE l.org_id = $1 AND l.worker_id = $2 AND NOT x.sites ? l.site_id AND ` + placed,
		`INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT $1, $2, s.site_id FROM ` + ofWorker + `, sites s WHERE s.org_id = $1 AND x.sites ? s.site_id ON CONFLICT DO NOTHING`,
	},
}

const (
	// oldOne has nothing new in the network m get the login $2.
	oldOne = `UPDATE management_networks m SET outdated_logins = ARRAY(SELECT DISTINCT o FROM unnest(m.outdated_logins || $2::text) o ORDER BY 1), reads_since = NULL, v2c_sent_by_itself_since = NULL`
	// goesByIt says that the network m has the login l, which is $2.
	goesByIt = `m.org_id = $1 AND l.org_id = $1 AND l.login_id = $2 AND m.left_alone_at IS NULL
		AND EXISTS (SELECT 1 FROM management_network_logins n WHERE n.org_id = $1 AND n.management_network_id = m.management_network_id AND n.login_id = $2)`
)

// enteredLogins is when each login was entered. If somebody has entered one again since the backup, nothing new gets the one from the backup, whichever
// network goes by it: it may not have been there when that was. There's no login in the file.
var enteredLogins = kind{
	name: "logins", rules: loginRules, says: []string{"snmp_login.created", "snmp_login.changed", "snmp_login.put_together"}, takes: []string{"snmp_login.deleted"}, matters: []string{"entered"},
	called: func(_ string, is map[string]any) string { return calledBy(is["name"], nil) },
	why:    func(_, _ map[string]any) string { return "the backup has it as it was before" },
	read:   `SELECT login_id, jsonb_build_object('name', name, 'entered', entered_at) FROM snmp_logins WHERE org_id = $1`,
	remove: []string{oldOne + ` FROM snmp_logins l WHERE ` + goesByIt},
	change: []string{oldOne + ` FROM snmp_logins l, jsonb_to_record($3::jsonb) x (entered timestamptz) WHERE ` + goesByIt + ` AND l.entered_at IS DISTINCT FROM x.entered`},
	// One that somebody has deleted was entered at no time, as far as the backup's one goes.
	fallen: func(value json.RawMessage) json.RawMessage {
		is := fields(value)
		is["entered"] = nil
		raw, err := json.Marshal(is)
		if err != nil {
			return value
		}
		return raw
	},
}

// within says whether everything in a is in b, too.
func within(a, b any) bool {
	x, _ := a.([]any)
	y, _ := b.([]any)
	return !slices.ContainsFunc(x, func(one any) bool { return !slices.Contains(y, one) })
}

// put does what brings one of them back: change if the backup has it, and add if it doesn't. before is as in run.
func (k kind) put(ctx context.Context, tx pgx.Tx, statements []string, org, key string, is json.RawMessage, before bool) (changed bool, err error) {
	if k.does == nil {
		return k.run(ctx, tx, statements, org, key, is, before)
	}
	return k.tolerate(ctx, tx, key, is, func(tx pgx.Tx) (bool, error) {
		changed, err := k.does(ctx, tx, org, key, is)
		if err != nil {
			return false, fmt.Errorf("keepaway: bringing back %s after a restore (%s): %w", k.name, key, err)
		}
		return changed, nil
	})
}
