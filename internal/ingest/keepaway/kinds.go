package keepaway

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// kind is one sort of what keeps eyes and workers away. Its SQL has the organization as $1, the key of a single one as $2, and what the file says
// about it as $3. {columns} stands for those of its columns that the file has, and {x} for the same ones of x: the file can be from another version.
// {how} and {x how} are the same without those that say where it is.
type kind struct {
	name string
	// read returns the key of each, and what there is to say about it.
	read string
	// columns are those of a table that's written down as it is. The first few of them say where it is.
	columns []string
	where   int
	// remove is for what somebody has taken away since the backup, and change for what's different. Without the first, that isn't this file's
	// business.
	remove, change []string
	// reset replaces remove when other rows depend on the decision being removed.
	reset func(ctx context.Context, tx pgx.Tx, org, key string) (bool, error)
	// fallen is for what remove can't take away: it returns what somebody has left of it, and everything that goes by it changes.
	fallen func(value json.RawMessage) json.RawMessage
	// add is for what the backup doesn't have. It has a $4 as well: whether change has just taken it away, to make room for another one. If something
	// else has its place, instead is what happens to that. lost is for what's still missing after all kinds are back. Both are only for what's newer than
	// the backup.
	add, instead, lost []string
	// addOnlyGuards means add protects future discoveries but leaves existing rows at this place untouched.
	addOnlyGuards bool
	// does is for what the api has functions for, because there's more to it than one row. It takes the place of change and add, and returns whether
	// that has changed anything.
	does func(ctx context.Context, tx pgx.Tx, org, key string, is json.RawMessage) (bool, error)
	// loses says whether lost is for one of them at all. was is all that's in the file.
	loses func(key string, is map[string]any, was contents) bool
	// resume is for what a restore has paused, and only if the file knows all that's newer than the backup.
	resume []string
	// place are the fields of which only one can be the same at a time.
	place []string
	// madeAgain is for what the backup has in the place of something that somebody has made again since, on top of what's stricter, see inPlaceOf.
	madeAgain func(counts map[string]any)

	// says and takes are the actions in the log of changes by which people change one of them, and take it away. If a kind has none that take
	// something away, whatever isn't there any more was taken away. stays says that nobody ever takes one away, and vanishes that whatever isn't there any
	// more was taken away unless the database was restored: the log of changes has it under something else then. replaced says that something else in the
	// database has taken its place, so nobody has taken it away.
	says, takes     []string
	stays, vanishes bool
	replaced        func(is json.RawMessage, now map[string]json.RawMessage) bool
	// saidIn is the field with the time at which somebody has said it. The log of changes doesn't tell everywhere which one it was about.
	saidIn string

	// rules say what counts of each field if the file is from another backup, see File.next. whole looks at all of them together after that.
	rules map[string]rule
	whole func(has, is, counts map[string]any) map[string]any
	// tolerant leaves out what the database doesn't take, and notes it there. Without it, that stops a restore.
	tolerant *report
	// again returns what the file has about one of them, with what somebody has entered again since a restore, if there's anything: as is what a restore
	// has made of it, and now what it's like by now. It's for what the log of changes has under something else.
	again func(is, as, now json.RawMessage) (json.RawMessage, bool)

	// called returns what to call one of them, for whoever restores the database.
	called func(key string, is map[string]any) string
	// matters are the fields that people have to hear of if a restore couldn't bring them back. None: all of them.
	matters []string
	// why says what has kept a restore from bringing it back, if there's something to say about that: is is what the file has, and as what it has become.
	why func(is, as map[string]any) string
	// missed says whether they also have to hear of it if a restore couldn't bring back any of it.
	missed func(is map[string]any) bool
}

var rangeColumns = []string{
	"site_id", "address_space_id", "eye_id", "kind", "cidr", "interface", "anchor", "sweep_every", "arp_refresh_every", "ipv6_probe_every", "neighbor_table_every", "listen",
	"ask_every", "reverse_dns", "resolvers", "tcp_ports", "packets_per_second", "port_scan", "whole_blocks_override", "every_port_off",
}

var choiceColumns = []string{"ip", "mac", "engine_id", "wanted", "as_new", "despite", "chosen_at", "chosen_by"}

const (
	ofRange = `jsonb_populate_record(NULL::ranges, $3::jsonb) x`
	// fits says that the range x can be there: its site, its address space and its eye are.
	fits = `EXISTS (SELECT 1 FROM sites s WHERE s.org_id = $1 AND s.site_id = x.site_id) AND EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.address_space_id)
		AND EXISTS (SELECT 1 FROM eyes y WHERE y.org_id = $1 AND y.eye_id = x.eye_id AND (x.kind = 'attached' OR y.routed_address_space_id = x.address_space_id))`
	// silent says that nobody does anything in the range r by its schedule.
	silent = `r.sweep_every IS NULL AND r.arp_refresh_every IS NULL AND r.ipv6_probe_every IS NULL AND r.neighbor_table_every IS NULL AND r.listen = '{}'`

	ofNetwork = `jsonb_to_record($3::jsonb) x (space text, cidr cidr, site text, asks boolean, once boolean, alone timestamptz, goes_on boolean, by_itself boolean, sends_v2c boolean, old_logins jsonb, old_eyes jsonb, eyes jsonb, logins jsonb)`
	ofSwitch  = `jsonb_to_record($3::jsonb) x (away boolean, since timestamptz, eye text, network boolean, by_hand boolean, withdrawn boolean, space text, ip inet, mac macaddr, login text, entered timestamptz)`
	ofEyes    = `(SELECT coalesce(jsonb_agg(e.eye_id ORDER BY e.eye_id), '[]') FROM management_network_eyes e WHERE e.org_id = m.org_id AND e.management_network_id = m.management_network_id)`
	ofLogins  = `(SELECT coalesce(jsonb_object_agg(l.login_id, l.entered_at), '{}') FROM management_network_logins n JOIN snmp_logins l USING (org_id, login_id) WHERE n.org_id = m.org_id AND n.management_network_id = m.management_network_id)`

	// oldEyes and oldLogins are those of the network m that aren't its own any more, as the file says it: x.eyes and x.logins are as in ofEyes and ofLogins.
	oldEyes   = `ARRAY(SELECT e.eye_id FROM management_network_eyes e WHERE e.org_id = m.org_id AND e.management_network_id = m.management_network_id AND (e.eye_id = ANY (m.outdated_eyes) OR NOT x.eyes ? e.eye_id) ORDER BY 1)`
	oldLogins = `ARRAY(SELECT l.login_id FROM management_network_logins n JOIN snmp_logins l USING (org_id, login_id) WHERE n.org_id = m.org_id AND n.management_network_id = m.management_network_id
		AND (l.login_id = ANY (m.outdated_logins) OR x.logins ->> l.login_id IS NULL OR (x.logins ->> l.login_id)::timestamptz > l.entered_at) ORDER BY 1)`

	// entered is when the login of the switch s was entered, or NULL if nobody knows.
	entered = `CASE WHEN s.login_id IS NULL THEN s.login_since ELSE (SELECT l.entered_at FROM snmp_logins l WHERE l.org_id = s.org_id AND l.login_id = s.login_id) END`
	// shutOut is the eye that had the key $2, if it has no other one.
	shutOut = `(SELECT k.eye_id FROM eye_keys k WHERE k.org_id = $1 AND k.nkey = $2 AND NOT EXISTS (SELECT 1 FROM eye_keys o WHERE o.org_id = $1 AND o.eye_id = k.eye_id AND o.revoked_at IS NULL))`
)

// setAside is what the api does with the logins and the eyes of management networks that are left alone.
const setAside = `WITH alone AS (SELECT org_id, management_network_id FROM management_networks WHERE org_id = $1 AND left_alone_at IS NOT NULL),
	logins AS (DELETE FROM management_network_logins l USING alone WHERE l.org_id = alone.org_id AND l.management_network_id = alone.management_network_id RETURNING l.*),
	eyes AS (DELETE FROM management_network_eyes e USING alone WHERE e.org_id = alone.org_id AND e.management_network_id = alone.management_network_id RETURNING e.*),
	kept AS (INSERT INTO paused_network_logins SELECT * FROM logins)
	INSERT INTO paused_network_eyes SELECT * FROM eyes`

// givenBack is what it does with what somebody has set up there: that's read on as they've set it up.
const givenBack = `UPDATE infrastructure_devices d SET by_network = false, was_by_hand = false, hand_over_at = NULL FROM management_networks m WHERE m.org_id = $1 AND m.left_alone_at IS NOT NULL
	AND d.org_id = $1 AND d.address_space_id = m.address_space_id AND d.address <<= m.cidr AND d.by_network AND d.was_by_hand`

// saidOfIt says that somebody has said something about the network m since the restore.
const saidOfIt = `EXISTS (SELECT 1 FROM audit_log a WHERE a.org_id = $1 AND a.object_kind = 'management_network' AND a.object_id = m.management_network_id AND a.actor_kind <> 'nobody'
	AND a.at > (SELECT greatest(r.restored_at, r.backup_from) FROM restores r WHERE r.org_id = $1 ORDER BY r.restored_at DESC LIMIT 1))`

// networkActions are those by which people say how a management network is.
var networkActions = []string{"management_network.added", "management_network.changed", "management_network.asked", "management_network.left_alone", "management_network.looked_at_again"}

const (
	networks = "management networks"
	gear     = "gear to read or to leave alone"
)

// kinds are all of them, in the order in which they come back. TestEveryChangeIsThoughtOf has what isn't in here, and why.
var kinds = []kind{
	{
		name: "exclusions", rules: exclusionRules, whole: wholeExclusion, place: []string{"space", "cidr"}, says: []string{"exclusion.created", "exclusion.changed"}, takes: []string{"exclusion.deleted"},
		called: func(_ string, is map[string]any) string { return calledBy(is["cidr"], is["reason"]) },
		read:   `SELECT exclusion_id, jsonb_build_object('space', address_space_id, 'cidr', cidr, 'reason', reason) FROM exclusions WHERE org_id = $1`,
		remove: []string{`DELETE FROM exclusions WHERE org_id = $1 AND exclusion_id = $2`},
		change: []string{
			// Two of them can have swapped. One makes room, and comes back after that.
			`DELETE FROM exclusions e USING jsonb_to_record($3::jsonb) x (space text, cidr cidr) WHERE e.org_id = $1 AND e.exclusion_id = $2
				AND EXISTS (SELECT 1 FROM exclusions o WHERE o.org_id = $1 AND o.exclusion_id <> $2 AND o.address_space_id IS NOT DISTINCT FROM x.space AND o.cidr = x.cidr)`,
			`UPDATE exclusions e SET address_space_id = x.space, cidr = x.cidr, reason = x.reason FROM jsonb_to_record($3::jsonb) x (space text, cidr cidr, reason text) WHERE e.org_id = $1 AND e.exclusion_id = $2
				AND (x.space IS NULL OR EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.space))`,
		},
		// Without its address space, there's nothing that it could be about.
		add: []string{`INSERT INTO exclusions (org_id, exclusion_id, address_space_id, cidr, reason) SELECT $1, $2, x.space, x.cidr, x.reason FROM jsonb_to_record($3::jsonb) x (space text, cidr cidr, reason text)
			WHERE x.space IS NULL OR EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.space) ON CONFLICT DO NOTHING`},
	},
	{
		name: "owned networks", says: []string{"owned_network.added"}, takes: []string{"owned_network.removed"},
		called: func(key string, _ map[string]any) string { return key },
		read:   `SELECT cidr::text, '{}'::jsonb FROM owned_networks WHERE org_id = $1`,
		remove: []string{`DELETE FROM owned_networks WHERE org_id = $1 AND cidr = $2::text::cidr`},
	},
	{
		name: "eyes", rules: eyeRules, says: []string{"eye.changed"}, matters: []string{"packets"},
		called: func(_ string, is map[string]any) string { return calledBy(is["name"], nil) },
		read:   `SELECT eye_id, jsonb_build_object('packets', routed_packets_per_second, 'name', name) FROM eyes WHERE org_id = $1`,
		change: []string{`UPDATE eyes SET routed_packets_per_second = ($3::jsonb ->> 'packets')::integer WHERE org_id = $1 AND eye_id = $2`},
	},
	{
		name: "ranges", rules: rangeRules, place: []string{"eye_id", "address_space_id", "cidr"}, columns: rangeColumns, where: 7,
		says: []string{"range.created", "range.changed", "range.every_port_off", "range.every_port_on"}, takes: []string{"range.deleted"},
		called:  func(_ string, is map[string]any) string { return calledBy(is["cidr"], nil) },
		matters: append([]string{"cidr"}, rangeColumns[7:]...),
		// Whoever is there is scanned now.
		missed: func(is map[string]any) bool {
			return is["port_scan"] == false || is["every_port_off"] == true
		},
		read: `SELECT range_id, to_jsonb(r) - '{org_id,range_id,created_at,routed_address_space_id}'::text[] FROM ranges r WHERE org_id = $1`,
		remove: []string{
			`DELETE FROM ranges WHERE org_id = $1 AND range_id = $2`,
			`UPDATE arp_coverage SET ended_silent = false WHERE org_id = $1 AND range_id = $2 AND ended_silent`,
		},
		change: []string{
			`DELETE FROM ranges r USING ` + ofRange + ` WHERE r.org_id = $1 AND r.range_id = $2 AND ` + fits + `
				AND EXISTS (SELECT 1 FROM ranges o WHERE o.org_id = $1 AND o.range_id <> $2 AND o.eye_id = x.eye_id AND o.address_space_id = x.address_space_id AND o.cidr = x.cidr)`,
			`UPDATE ranges r SET ({columns}) = ROW({x}) FROM ` + ofRange + ` WHERE r.org_id = $1 AND r.range_id = $2 AND ` + fits,
			// It belongs to somebody now whom the backup doesn't know. So the one who had it before goes on, and no further than it says now.
			`UPDATE ranges r SET ({how}) = ROW({x how}) FROM ` + ofRange + ` WHERE r.org_id = $1 AND r.range_id = $2 AND NOT (` + fits + `) AND NOT (` + silent + `)`,
			// One that a restore has only put there to say no, see add, goes on doing nothing else.
			`UPDATE ranges r SET port_scan = coalesce(x.port_scan, r.port_scan), every_port_off = coalesce(x.every_port_off, r.every_port_off), whole_blocks_override = r.whole_blocks_override AND coalesce(x.whole_blocks_override, true)
				FROM ` + ofRange + ` WHERE r.org_id = $1 AND r.range_id = $2 AND NOT (` + fits + `) AND ` + silent,
			`UPDATE ranges r SET cidr = x.cidr FROM ` + ofRange + ` WHERE r.org_id = $1 AND r.range_id = $2 AND NOT (` + fits + `) AND x.cidr << r.cidr AND (r.anchor IS NULL OR r.anchor << x.cidr)
				AND NOT EXISTS (SELECT 1 FROM ranges o WHERE o.org_id = $1 AND o.range_id <> $2 AND o.eye_id = r.eye_id AND o.address_space_id = r.address_space_id AND o.cidr = x.cidr)`,
		},
		add: []string{
			// Whoever is there is scanned, with or without a range. So one that says no has to be there. whole_blocks_override doesn't: it lifts what
			// keeps workers away from a controller or a medical device.
			`INSERT INTO ranges (org_id, range_id, {columns}) SELECT $1, $2, {x} FROM ` + ofRange + ` WHERE ` + fits + ` AND ($4::boolean OR NOT x.port_scan OR x.every_port_off) ON CONFLICT DO NOTHING`,
			// Without its eye, whoever has the network around it says no there, and does nothing else.
			`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, anchor, sweep_every, arp_refresh_every, ipv6_probe_every, neighbor_table_every, ask_every, listen, reverse_dns, port_scan, whole_blocks_override, every_port_off)
				SELECT $1, $2, r.site_id, r.address_space_id, r.eye_id, r.kind, x.cidr, r.interface, r.anchor, NULL, NULL, NULL, NULL, NULL, '{}', false, x.port_scan, false, x.every_port_off
				FROM ` + ofRange + ` JOIN LATERAL (SELECT * FROM ranges o WHERE o.org_id = $1 AND o.address_space_id = x.address_space_id AND o.cidr >> x.cidr ORDER BY masklen(o.cidr) DESC, o.range_id LIMIT 1) r ON true
				WHERE NOT (` + fits + `) AND (NOT x.port_scan OR x.every_port_off) ON CONFLICT DO NOTHING`,
		},
	},
	{
		name: networks, rules: networkRules, whole: wholeNetwork, place: []string{"space", "cidr"}, madeAgain: withOldLogins, saidIn: "alone", says: networkActions, takes: []string{"management_network.deleted"},
		called: func(_ string, is map[string]any) string { return calledBy(is["cidr"], nil) },
		// One that's left alone has its eyes and its logins somewhere else, until somebody has it looked at again.
		read: `SELECT management_network_id, jsonb_build_object('space', address_space_id, 'cidr', cidr, 'site', site_id, 'asks', asks, 'once', asked_once_a_day,
				'alone', left_alone_at, 'goes_on', goes_on, 'by_itself', by_itself, 'sends_v2c', sends_v2c,
				'old_logins', (SELECT coalesce(jsonb_object_agg(l.login_id, l.entered_at), '{}') FROM snmp_logins l WHERE l.org_id = m.org_id AND l.login_id = ANY (m.outdated_logins)), 'old_eyes', to_jsonb(outdated_eyes),
				'eyes', (SELECT coalesce(jsonb_agg(e.eye_id ORDER BY e.eye_id), '[]') FROM (SELECT * FROM management_network_eyes UNION ALL SELECT * FROM paused_network_eyes) e
					WHERE e.org_id = m.org_id AND e.management_network_id = m.management_network_id),
				'logins', (SELECT coalesce(jsonb_agg(l.login_id ORDER BY l.place), '[]') FROM (SELECT * FROM management_network_logins UNION ALL SELECT * FROM paused_network_logins) l
					WHERE l.org_id = m.org_id AND l.management_network_id = m.management_network_id))
			FROM management_networks m WHERE org_id = $1`,
		// Whoever is there gets a login now.
		missed: func(is map[string]any) bool { return is["alone"] != nil },
		remove: []string{`DELETE FROM management_networks WHERE org_id = $1 AND management_network_id = $2`},
		change: []string{
			`WITH again AS (DELETE FROM paused_network_logins WHERE org_id = $1 AND management_network_id = $2 RETURNING *) INSERT INTO management_network_logins SELECT * FROM again`,
			`WITH again AS (DELETE FROM paused_network_eyes WHERE org_id = $1 AND management_network_id = $2 RETURNING *) INSERT INTO management_network_eyes SELECT * FROM again`,
			// If somebody has left it alone, that holds wherever it is. A file from before that was possible says nothing about it, nor about the rest.
			`UPDATE management_networks m SET asks = x.asks, asked_once_a_day = x.once, left_alone_at = CASE WHEN $3::jsonb ? 'alone' THEN x.alone ELSE m.left_alone_at END,
				goes_on = coalesce(x.goes_on, m.goes_on), by_itself = coalesce(x.by_itself, m.by_itself), sends_v2c = coalesce(x.sends_v2c, m.sends_v2c),
				-- A login only counts as old if this backup has none that was entered later. What nobody can make sense of counts for all of them.
				outdated_logins = CASE WHEN x.old_logins IS NULL THEN m.outdated_logins ELSE ARRAY(SELECT l.login_id FROM snmp_logins l WHERE l.org_id = $1 AND x.logins ? l.login_id
					AND (jsonb_typeof(x.old_logins) <> 'object' OR l.entered_at <= (x.old_logins ->> l.login_id)::timestamptz) ORDER BY 1) END,
				outdated_eyes = CASE WHEN x.old_eyes IS NULL THEN m.outdated_eyes ELSE ARRAY(SELECT y.eye_id FROM eyes y WHERE y.org_id = $1 AND x.eyes ? y.eye_id AND (jsonb_typeof(x.old_eyes) <> 'array' OR x.old_eyes ? y.eye_id) ORDER BY 1) END
				FROM ` + ofNetwork + ` WHERE m.org_id = $1 AND m.management_network_id = $2`,
			`UPDATE management_networks SET reads_since = CASE WHEN left_alone_at IS NULL AND outdated = '' THEN reads_since END, v2c_sent_by_itself_since = CASE WHEN left_alone_at IS NULL AND outdated = '' AND sends_v2c THEN v2c_sent_by_itself_since END
				WHERE org_id = $1 AND management_network_id = $2`,
			`UPDATE management_networks m SET address_space_id = x.space, cidr = x.cidr, site_id = x.site FROM ` + ofNetwork + ` WHERE m.org_id = $1 AND m.management_network_id = $2
				AND EXISTS (SELECT 1 FROM sites s WHERE s.org_id = $1 AND s.site_id = x.site) AND EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.space)
				AND NOT EXISTS (SELECT 1 FROM management_networks o WHERE o.org_id = $1 AND o.management_network_id <> $2 AND o.address_space_id = x.space AND o.cidr = x.cidr)`,
			// If the backup knows none of its logins, somebody has replaced them. What's read already goes on with the old ones then, and nothing new
			// gets them, see "reading". It's the same with its eyes.
			`DELETE FROM management_network_logins WHERE org_id = $1 AND management_network_id = $2 AND ($3::jsonb -> 'logins' = '[]' OR EXISTS (SELECT 1 FROM snmp_logins s WHERE s.org_id = $1 AND ($3::jsonb -> 'logins') ? s.login_id))`,
			`INSERT INTO management_network_logins (org_id, management_network_id, login_id, place) SELECT $1, $2, l.id, l.n - 1 FROM jsonb_array_elements_text($3::jsonb -> 'logins') WITH ORDINALITY l (id, n)
				JOIN snmp_logins s ON s.org_id = $1 AND s.login_id = l.id`,
			`DELETE FROM management_network_eyes WHERE org_id = $1 AND management_network_id = $2 AND NOT ($3::jsonb -> 'eyes') ? eye_id AND ($3::jsonb -> 'eyes' = '[]' OR EXISTS (SELECT 1 FROM eyes y WHERE y.org_id = $1 AND ($3::jsonb -> 'eyes') ? y.eye_id))`,
			`INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) SELECT $1, $2, y.eye_id FROM eyes y WHERE y.org_id = $1 AND ($3::jsonb -> 'eyes') ? y.eye_id ON CONFLICT DO NOTHING`,
			// If it can't be where it is now, nobody reads anything there.
			`DELETE FROM management_network_eyes e USING management_networks m, ` + ofNetwork + ` WHERE e.org_id = $1 AND e.management_network_id = $2 AND m.org_id = $1 AND m.management_network_id = $2 AND (m.address_space_id, m.cidr) IS DISTINCT FROM (x.space, x.cidr)`,
			setAside, givenBack,
		},
		// Whoever has set up gear there would have the same network made again, and looked at. So one that's left alone has to be there.
		add: []string{
			`INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id, asks, asked_once_a_day, left_alone_at, goes_on, by_itself, sends_v2c)
				SELECT $1, $2, x.space, x.cidr, x.site, x.asks, x.once, x.alone, x.goes_on, x.by_itself, x.sends_v2c FROM ` + ofNetwork + ` WHERE x.alone IS NOT NULL
				AND NOT EXISTS (SELECT 1 FROM management_networks o WHERE o.org_id = $1 AND o.address_space_id = x.space AND o.cidr && x.cidr)
				AND EXISTS (SELECT 1 FROM sites s WHERE s.org_id = $1 AND s.site_id = x.site) AND EXISTS (SELECT 1 FROM address_spaces a WHERE a.org_id = $1 AND a.address_space_id = x.space) ON CONFLICT DO NOTHING`,
			`INSERT INTO paused_network_logins (org_id, management_network_id, login_id, place) SELECT $1, m.management_network_id, l.id, l.n - 1 FROM management_networks m, jsonb_array_elements_text($3::jsonb -> 'logins') WITH ORDINALITY l (id, n)
				JOIN snmp_logins s ON s.org_id = $1 AND s.login_id = l.id WHERE m.org_id = $1 AND m.management_network_id = $2`,
			// That table has no default for the last one.
			`INSERT INTO paused_network_eyes (org_id, management_network_id, eye_id, left_alone) SELECT $1, m.management_network_id, y.eye_id, '{}' FROM management_networks m JOIN eyes y USING (org_id) WHERE m.org_id = $1 AND m.management_network_id = $2 AND ($3::jsonb -> 'eyes') ? y.eye_id`,
		},
		// The same addresses are in another network, such as one that was made again after the wrong backup. Unless somebody has said something about that
		// one since the restore, it's left alone in the place of this one.
		instead: []string{
			`UPDATE management_networks m SET left_alone_at = coalesce(m.left_alone_at, x.alone), asks = false, reads_since = NULL, v2c_sent_by_itself_since = NULL FROM ` + ofNetwork + `
				WHERE m.org_id = $1 AND m.management_network_id <> $2 AND x.alone IS NOT NULL AND m.address_space_id = x.space AND m.cidr && x.cidr AND NOT ` + saidOfIt,
			setAside, givenBack,
		},
		// Whatever somebody has left alone there can't be left alone without it. So nobody makes it again because of gear that's set up by hand: that would
		// be a network of a /22 at most, around the gear. That gear is read on. If it has another network already, nobody makes one because of it.
		loses: decided,
		lost: []string{`UPDATE infrastructure_devices d SET by_network = false, was_by_hand = false, hand_over_at = NULL, network_withdrawn = true FROM ` + ofNetwork + ` WHERE d.org_id = $1 AND $2::text IS NOT NULL
			AND d.address_space_id = x.space AND network(set_masklen(d.address, 22)) && x.cidr AND (NOT d.by_network OR d.was_by_hand) AND NOT d.network_withdrawn
			AND NOT EXISTS (SELECT 1 FROM management_networks m WHERE m.org_id = $1 AND m.address_space_id = x.space AND m.cidr && x.cidr AND ` + saidOfIt + `)
			AND NOT EXISTS (SELECT 1 FROM management_networks m WHERE m.org_id = $1 AND m.address_space_id = x.space AND m.cidr >>= d.address AND NOT m.cidr && x.cidr)`},
	},
	{
		name: gear, rules: gearRules, whole: wholeGear, place: []string{"space", "about"}, columns: choiceColumns, saidIn: "chosen_at",
		called: func(key string, is map[string]any) string { return calledBy(is["ip"], is["wanted"]) },
		read: `SELECT management_network_id || ' ' || about, to_jsonb(g) - '{org_id,management_network_id,about}'::text[] || jsonb_build_object('space', m.address_space_id, 'about', about)
			FROM gear_choices g JOIN management_networks m USING (org_id, management_network_id) WHERE org_id = $1`,
		remove: []string{`DELETE FROM gear_choices WHERE org_id = $1 AND management_network_id = split_part($2, ' ', 1) AND about = split_part($2, ' ', 2)`},
		change: []string{`UPDATE gear_choices g SET ({columns}) = ROW({x}) FROM jsonb_populate_record(NULL::gear_choices, $3::jsonb) x WHERE g.org_id = $1 AND g.management_network_id = split_part($2, ' ', 1) AND g.about = split_part($2, ' ', 2)`},
		add: []string{`INSERT INTO gear_choices (org_id, management_network_id, about, {columns}) SELECT $1, m.management_network_id, split_part($2, ' ', 2), {x} FROM jsonb_populate_record(NULL::gear_choices, $3::jsonb) x, management_networks m
			WHERE m.org_id = $1 AND m.management_network_id = split_part($2, ' ', 1) ON CONFLICT DO NOTHING`},
		// Its network was made since the backup. If there's another one around it, such as the one from before, it's left alone in there. Nothing is read
		// because of this.
		instead: []string{`INSERT INTO gear_choices AS g (org_id, management_network_id, about, {columns}) SELECT $1, m.management_network_id, split_part($2, ' ', 2), {x}
			FROM jsonb_populate_record(NULL::gear_choices, $3::jsonb) x, jsonb_to_record($3::jsonb) w (space text), management_networks m
			WHERE m.org_id = $1 AND m.address_space_id = w.space AND m.cidr >>= x.ip AND x.wanted = 'leave' AND NOT ` + saidOfIt + ` ON CONFLICT DO NOTHING`},
	},
	{
		// Those that somebody has deleted are in another file, see deletion.Journal.RestoreGear.
		name: "switches", addOnlyGuards: true, rules: switchRules, whole: wholeSwitch, place: []string{"space", "ip"}, columns: []string{"careful_neighbors", "topology_every", "fdb_every", "neighbors_every", "port_health"},
		says:    []string{"switch.added", "switch.changed", "switch.out_of_service", "switch.brought_back", "switch.read_by_press", "switch.mac_approved", "switch.replaced", "switch.mac_removed"},
		called:  func(_ string, is map[string]any) string { return calledBy(is["name"], is["ip"]) },
		matters: []string{"away", "ip", "outdated", "withdrawn", "careful_neighbors", "topology_every", "fdb_every", "neighbors_every", "port_health"},
		why: func(is, as map[string]any) string {
			switch {
			case as["outdated"] == true && is["outdated"] != true, as["withdrawn"] == true && is["withdrawn"] == false:
				return "its login has changed since the backup"
			case is["ip"] != as["ip"]:
				return fmt.Sprintf("the backup has it at %v", as["ip"])
			case is["away"] == false && as["away"] == true && is["eye"] != nil:
				return "the backup doesn't know its eye"
			}
			return ""
		},
		// What's out of service by itself, or because it's a part of another one, comes back by itself. In service and without an eye, it isn't read.
		read: `SELECT d.infrastructure_device_id, jsonb_build_object('away', o.away, 'space', d.address_space_id, 'ip', host(d.address), 'eye', d.poller_eye_id, 'network', d.by_network, 'by_hand', d.was_by_hand, 'withdrawn', d.network_withdrawn, 'name', d.name,
				'careful_neighbors', s.careful_neighbors, 'topology_every', s.topology_every, 'fdb_every', s.fdb_every, 'neighbors_every', s.neighbors_every, 'port_health', s.port_health,
				'login', s.login_id, 'entered', ` + entered + `, 'outdated', coalesce(s.login_outdated, false))
				|| CASE WHEN o.away OR d.poller_eye_id IS NULL AND NOT d.by_network THEN jsonb_build_object('since', d.out_of_service_at, 'mac', coalesce(s.approved_macs[1], (SELECT b.mac FROM bindings b WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.device_id = d.device_id AND b.closed_at IS NULL AND NOT b.contested LIMIT 1),
					(SELECT v.mac FROM device_macs v WHERE v.org_id = d.org_id AND v.device_id = d.device_id ORDER BY v.mac LIMIT 1))) ELSE '{}' END
			FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
				CROSS JOIN LATERAL (SELECT CASE WHEN d.same_as IS NULL AND d.retired_after IS NULL AND NOT ` + inventory.GivenWay("d") + ` THEN d.out_of_service_at IS NOT NULL END AS away) o
			WHERE d.org_id = $1`,
		change: []string{
			`UPDATE infrastructure_snmp s SET ({columns}) = ROW({x}) FROM jsonb_populate_record(NULL::infrastructure_snmp, $3::jsonb) x WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND x.careful_neighbors IS NOT NULL`,
			`UPDATE infrastructure_devices d SET out_of_service_at = coalesce(d.out_of_service_at, x.since, now()), retired_after = NULL FROM ` + ofSwitch + ` WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND x.away AND d.same_as IS NULL`,
			// Somebody has taken its eye away, so nobody reads it. Its network would give it another one.
			`UPDATE infrastructure_devices d SET poller_eye_id = NULL, by_network = false, hand_over_at = NULL FROM ` + ofSwitch + ` WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND NOT x.away AND x.eye IS NULL AND NOT x.network AND d.out_of_service_at IS NULL`,
			// Its network has looked after it, and doesn't any more, because it's left alone, say. Then it's read as somebody has set it up. And if somebody
			// has taken it out of its network, nobody makes another one because of it.
			`UPDATE infrastructure_devices d SET by_network = false, was_by_hand = false, hand_over_at = NULL, network_withdrawn = coalesce(x.withdrawn, d.network_withdrawn) FROM ` + ofSwitch + ` WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND NOT x.network
				AND d.address = x.ip AND d.address_space_id = x.space AND (d.by_network OR d.network_withdrawn <> x.withdrawn)`,
			// Another eye reads it now, or somebody has brought it back. That only holds where it was then, and with an eye that the backup knows:
			// otherwise, somebody else would get the login, or through another eye. If the login is another one by now, the backup only has the old
			// one. While the switch was in service, that went there all the time. If it's only back in service now, it doesn't.
			`WITH now AS (UPDATE infrastructure_devices d SET out_of_service_at = NULL, last_poller_eye_id = NULL, poller_eye_id = y.eye_id, by_network = x.network, was_by_hand = coalesce(x.by_hand, d.was_by_hand AND x.network),
						network_withdrawn = coalesce(x.withdrawn, d.network_withdrawn)
					FROM ` + ofSwitch + ` JOIN eyes y ON y.org_id = $1 AND y.eye_id = x.eye
					WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND NOT x.away AND d.address = x.ip AND d.address_space_id = x.space
						AND d.same_as IS NULL AND d.retired_after IS NULL AND d.poller_eye_id IS DISTINCT FROM y.eye_id
						AND NOT EXISTS (SELECT 1 FROM infrastructure_devices o WHERE o.org_id = $1 AND o.infrastructure_device_id <> $2 AND o.out_of_service_at IS NULL AND (o.name = d.name OR o.address_space_id = d.address_space_id AND o.address = d.address))
					RETURNING d.infrastructure_device_id, d.poller_eye_id, x.login, x.entered)
				-- The rest sees it as it was: whoever is at its address after it was out of service can be somebody else.
				UPDATE infrastructure_snmp s SET engine_id = CASE WHEN was.out_of_service_at IS NULL THEN s.engine_id END,
					login_outdated = s.login_outdated OR was.out_of_service_at IS NOT NULL AND (now.login IS DISTINCT FROM s.login_id OR coalesce(now.entered, 'epoch') > coalesce(` + entered + `, 'epoch')),
					engine_after = greatest(0, (SELECT max(c.version) FROM eye_configs c WHERE c.org_id = $1 AND c.eye_id = now.poller_eye_id), (SELECT h.applied_config_version FROM eye_heartbeats h WHERE h.org_id = $1 AND h.eye_id = now.poller_eye_id))
				FROM now JOIN infrastructure_devices was ON was.org_id = $1 AND was.infrastructure_device_id = now.infrastructure_device_id WHERE s.org_id = $1 AND s.infrastructure_device_id = now.infrastructure_device_id`,
			// Somebody has set it up, and has given it another login since. It's read on with the one that the backup has. But a network that's there because
			// of it, or that would be made, takes its login for all that's new there. Where a network has the same one, that says itself that it's old.
			`UPDATE infrastructure_devices d SET by_network = false, was_by_hand = false, hand_over_at = NULL, network_withdrawn = true FROM ` + ofSwitch + `, infrastructure_snmp s
				WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND s.org_id = $1 AND s.infrastructure_device_id = $2 AND (NOT d.by_network OR d.was_by_hand) AND NOT d.network_withdrawn
				AND (x.login IS DISTINCT FROM s.login_id OR coalesce(x.entered, 'epoch') > coalesce(` + entered + `, 'epoch'))
				AND NOT EXISTS (SELECT 1 FROM management_networks m JOIN management_network_logins l USING (org_id, management_network_id)
					WHERE m.org_id = $1 AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address AND l.login_id = s.login_id)`,
		},
		// The backup doesn't know it, so its management network would find it as something new.
		add: []string{`INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, wanted, chosen_at, chosen_by) SELECT $1, m.management_network_id, coalesce(x.mac::text, host(x.ip)), x.ip, x.mac, 'leave', coalesce(x.since, now()), ''
			FROM ` + ofSwitch + ` JOIN management_networks m ON m.org_id = $1 AND m.address_space_id = x.space AND m.cidr >>= x.ip WHERE $2::text IS NOT NULL AND (x.away OR NOT x.away AND x.eye IS NULL AND NOT x.network) ON CONFLICT DO NOTHING`},
	},
	{
		// Only those that were shut out are in here, and nobody lets a key in again. An eye that has enrolled again since has another one. If that one
		// was shut out as well, the eye is.
		name: "eyes that were shut out", rules: keyRules, stays: true, matters: []string{"again"},
		called: func(_ string, is map[string]any) string { return calledBy(is["name"], nil) },
		change: []string{`UPDATE eye_keys SET enrolled_again = coalesce(($3::jsonb ->> 'again')::boolean, false) WHERE org_id = $1 AND nkey = $2 AND revoked_at IS NOT NULL`},
		read: `SELECT k.nkey, jsonb_build_object('name', y.name, 'again', coalesce((SELECT n.revoked_at IS NULL FROM eye_keys n WHERE n.org_id = k.org_id AND n.eye_id = k.eye_id AND n.enrolled_at > k.enrolled_at ORDER BY n.enrolled_at DESC LIMIT 1), k.enrolled_again))
			FROM eye_keys k JOIN eyes y USING (org_id, eye_id) WHERE k.org_id = $1 AND k.revoked_at IS NOT NULL`,
		add: []string{
			// From now on, whenever that was: the message bus only hears of those that were shut out lately.
			`UPDATE eye_keys SET revoked_at = now(), enrolled_again = coalesce(($3::jsonb ->> 'again')::boolean, false) WHERE org_id = $1 AND nkey = $2 AND revoked_at IS NULL`,
			// As when somebody presses for it: nobody believes what it said any more, and no token lets it in again.
			`DELETE FROM eye_gateways WHERE org_id = $1 AND eye_id = ` + shutOut, `DELETE FROM eye_cards WHERE org_id = $1 AND eye_id = ` + shutOut, `DELETE FROM eye_addresses WHERE org_id = $1 AND eye_id = ` + shutOut,
			`DELETE FROM eye_networks WHERE org_id = $1 AND eye_id = ` + shutOut, `UPDATE eye_heartbeats SET elsewhere_told = false WHERE org_id = $1 AND eye_id = ` + shutOut,
			`DELETE FROM eye_network_reports WHERE org_id = $1 AND eye_id = ` + shutOut,
			`UPDATE enrollment_tokens SET revoked_at = now() WHERE org_id = $1 AND eye_id = ` + shutOut + ` AND used_at IS NULL AND revoked_at IS NULL`,
		},
	},
	{
		name: "workers that were shut out", rules: keyRules, stays: true, matters: []string{"again"},
		called: func(_ string, is map[string]any) string { return calledBy(is["name"], nil) },
		change: []string{`UPDATE worker_keys SET enrolled_again = coalesce(($3::jsonb ->> 'again')::boolean, false) WHERE org_id = $1 AND nkey = $2 AND revoked_at IS NOT NULL`},
		read: `SELECT k.nkey, jsonb_build_object('name', w.name, 'again', coalesce((SELECT n.revoked_at IS NULL FROM worker_keys n WHERE n.org_id = k.org_id AND n.worker_id = k.worker_id AND n.enrolled_at > k.enrolled_at ORDER BY n.enrolled_at DESC LIMIT 1), k.enrolled_again))
			FROM worker_keys k JOIN workers w USING (org_id, worker_id) WHERE k.org_id = $1 AND k.revoked_at IS NOT NULL`,
		add: []string{
			`UPDATE worker_keys SET revoked_at = now(), enrolled_again = coalesce(($3::jsonb ->> 'again')::boolean, false) WHERE org_id = $1 AND nkey = $2 AND revoked_at IS NULL`,
			`UPDATE worker_tokens SET revoked_at = now() WHERE org_id = $1 AND used_at IS NULL AND revoked_at IS NULL AND worker_id = (SELECT k.worker_id FROM worker_keys k WHERE k.org_id = $1 AND k.nkey = $2
				AND NOT EXISTS (SELECT 1 FROM worker_keys o WHERE o.org_id = $1 AND o.worker_id = k.worker_id AND o.revoked_at IS NULL))`,
		},
	},
	{
		// restore.sh stops this, because it can't know what's in the file. It only goes on where nothing is different from how it was: a login that the
		// backup doesn't know, or an eye, would leave the one before it to go to new gear. The api has every network go on an hour later, so that has to
		// be noted there.
		name: "reading by itself", rules: readingRules, whole: wholeReading, says: networkActions, matters: []string{"eyes", "logins"}, again: enteredAgain,
		called: func(_ string, is map[string]any) string { return calledBy(is["cidr"], nil) },
		why: func(is, as map[string]any) string {
			if !reflect.DeepEqual(is["logins"], as["logins"]) {
				return "its login has changed since the backup"
			}
			return "the backup doesn't know its eye"
		},
		change: []string{
			`UPDATE management_networks m SET outdated_eyes = ` + oldEyes + `, outdated_logins = ` + oldLogins + ` FROM jsonb_to_record($3::jsonb) x (eyes jsonb, logins jsonb) WHERE m.org_id = $1 AND m.management_network_id = $2 AND m.left_alone_at IS NULL`,
			// In an older backup, a network that goes on by itself may have begun again already, but without its community string. Both begin together.
			`UPDATE management_networks SET reads_since = NULL, v2c_sent_by_itself_since = NULL WHERE org_id = $1 AND management_network_id = $2 AND (outdated <> '' OR goes_on AND sends_v2c AND v2c_sent_by_itself_since IS NULL)`,
		},
		read: `SELECT management_network_id, jsonb_build_object('reads', reads_since, 'widened', widened_at, 'v2c', v2c_sent_by_itself_since, 'space', address_space_id, 'cidr', cidr, 'eyes', ` + ofEyes + `, 'logins', ` + ofLogins + `)
			FROM management_networks m WHERE org_id = $1`,
		resume: []string{`UPDATE management_networks m SET reads_since = x.reads, widened_at = x.widened, v2c_sent_by_itself_since = x.v2c
			FROM jsonb_to_record($3::jsonb) x (reads timestamptz, widened timestamptz, v2c timestamptz, space text, cidr cidr, eyes jsonb, logins jsonb)
			WHERE m.org_id = $1 AND m.management_network_id = $2 AND m.outdated = '' AND (x.space, x.cidr, x.eyes, x.logins) = (m.address_space_id, m.cidr, ` + ofEyes + `, ` + ofLogins + `)`},
	},
	visitorNetworks, everyPort, singleDevices, cameraPictures, workerPlaces, enteredLogins,
}

// decided says that somebody has had a say in a management network, or in something that's in there. One that only Panoptes has made can be made again.
func decided(key string, is map[string]any, was contents) bool {
	cidr, err := netip.ParsePrefix(fmt.Sprint(is["cidr"]))
	if err != nil || is["by_itself"] != true || is["alone"] != nil {
		return true
	}
	if chosen := was.kinds[gear]; chosen != nil {
		for about, e := range chosen.Is {
			if strings.HasPrefix(about, key+" ") && fields(e.Is)["wanted"] == "leave" {
				return true
			}
		}
	}
	if switches := was.kinds["switches"]; switches != nil {
		for _, e := range switches.Is {
			one := fields(e.Is)
			ip, err := netip.ParseAddr(fmt.Sprint(one["ip"]))
			if err == nil && one["space"] == is["space"] && cidr.Contains(ip) && (one["away"] == true || one["eye"] == nil && one["network"] == false) {
				return true
			}
		}
	}
	return false
}

// enteredAgain is for the logins of a management network. The rest stays as people have said it: the backup may not know its eye, or another login.
func enteredAgain(is, as, now json.RawMessage) (json.RawMessage, bool) {
	logins := func(of json.RawMessage) (text json.RawMessage, raw map[string]json.RawMessage, at map[string]time.Time, err error) {
		var network struct {
			Logins json.RawMessage `json:"logins"`
		}
		if err = json.Unmarshal(of, &network); err == nil {
			err = errors.Join(json.Unmarshal(network.Logins, &raw), json.Unmarshal(network.Logins, &at))
		}
		return network.Logins, raw, at, err
	}
	var compact bytes.Buffer // what's looked for below has no spaces
	if json.Compact(&compact, is) == nil {
		is = compact.Bytes()
	}
	text, all, _, err := logins(is)
	_, _, before, asErr := logins(as)
	_, raw, after, nowErr := logins(now)
	if errors.Join(err, asErr, nowErr) != nil || all == nil {
		return is, false
	}
	again := false
	for id, at := range after {
		if was, there := before[id]; there && at.After(was) {
			all[id], again = raw[id], true
		}
	}
	if !again {
		return is, false
	}
	// In the order that the database has, or it would never be the same as there.
	var list []string
	for _, id := range slices.SortedFunc(maps.Keys(all), func(a, b string) int { return cmp.Or(len(a)-len(b), strings.Compare(a, b)) }) {
		list = append(list, fmt.Sprintf("%q:%s", id, all[id]))
	}
	const field = `"logins":`
	old, changed := field+string(text), field+"{"+strings.Join(list, ",")+"}"
	if !bytes.Contains(is, []byte(old)) {
		return now, true // then all of it counts as entered again, and nothing gets lost without a sign
	}
	return bytes.Replace(is, []byte(old), []byte(changed), 1), true
}

// calledBy is what to call something, with what else there is to say about it.
func calledBy(name, more any) string {
	text := fmt.Sprint(name)
	if more != nil && more != "" {
		text += fmt.Sprintf(" (%v)", more)
	}
	return text
}

// all returns those of an organization that are in the database, by their keys.
func (k kind) all(ctx context.Context, tx pgx.Tx, org string) (map[string]json.RawMessage, error) {
	all := map[string]json.RawMessage{}
	rows, _ := tx.Query(ctx, k.read, org)
	var key, text string
	if _, err := pgx.ForEachRow(rows, []any{&key, &text}, func() (err error) {
		all[key], err = json.Marshal(json.RawMessage(text)) // as it is in the file
		return err
	}); err != nil {
		return nil, fmt.Errorf("keepaway: reading %s: %w", k.name, err)
	}
	return all, nil
}

// columnsIn fills in the columns that the file has.
func (k kind) columnsIn(sql string, is json.RawMessage) (string, error) {
	if len(k.columns) == 0 {
		return sql, nil
	}
	var has map[string]json.RawMessage
	if err := json.Unmarshal(is, &has); err != nil {
		return "", fmt.Errorf("keepaway: %w", err)
	}
	its := slices.DeleteFunc(slices.Clone(k.columns), func(c string) bool { _, ok := has[c]; return !ok })
	if len(its) == 0 {
		return "", fmt.Errorf("keepaway: the file says nothing about one of the %s", k.name)
	}
	how := slices.DeleteFunc(slices.Clone(its), func(c string) bool { return slices.Contains(k.columns[:k.where], c) })
	return strings.NewReplacer("{columns}", strings.Join(its, ", "), "{x}", "x."+strings.Join(its, ", x."), "{how}", strings.Join(how, ", "), "{x how}", "x."+strings.Join(how, ", x.")).Replace(sql), nil
}
