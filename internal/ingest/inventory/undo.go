package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Undoing a merge reads back what the merge changed, always in the same order: which device is a part of which, who had
// which address and when, and then everything else, which follows from that. See the decision record about the same
// device.

// recordVersion is what a record of a merge looks like. A program that doesn't know one refuses to undo the merge.
const recordVersion = 1

// polledVersion is that of a record with Polled in it. A program that only knows the other one would undo half of it.
const polledVersion = 2

// Record is what's kept of two devices when somebody merges them.
type Record struct {
	Version int
	identity.Record
	// Announced are the rows of passive_services of both. While they're one, one's announcement can replace the
	// other's.
	Announced []json.RawMessage
	// Scans are the rows of enrichment_settings of both.
	Scans []json.RawMessage
	// Polled is for two records of one switch: what the api needs to take those apart again. Set it with KeepPolled.
	Polled json.RawMessage `json:",omitempty"`
}

// KeepPolled adds what the api needs to undo a merge of two records of one switch.
func (r *Record) KeepPolled(what any) (err error) {
	r.Version = polledVersion
	if r.Polled, err = json.Marshal(what); err != nil {
		return fmt.Errorf("inventory: keeping how a switch was polled: %w", err)
	}
	return nil
}

// SameSwitch is an SQL expression: an array with the IDs under which a polled device was read, for the one that it has
// now. The history of what was read has the ID that it had then. $1 is the organization. It's an array and no list of
// rows, because Postgres would go through the whole history for that instead of using its index.
func SameSwitch(id string) string {
	return `(ARRAY[` + id + `] || ARRAY(SELECT sw.infrastructure_device_id FROM infrastructure_devices sw WHERE sw.org_id = $1 AND sw.same_as = ` + id + `))`
}

// ErrNewerRecord means that a newer version of Panoptes has merged the devices.
var ErrNewerRecord = errors.New("inventory: the record of the merge is from a newer version")

// Check reports whether this program can read the record. There's none for a merge from before they were kept.
func (r *Record) Check() error {
	if r != nil && r.Version != recordVersion && r.Version != polledVersion {
		return ErrNewerRecord
	}
	return nil
}

// Engine returns the part that the engine needs, or nil if there's no record.
func (r *Record) Engine() *identity.Record {
	if r == nil {
		return nil
	}
	return &r.Record
}

// family is a device $n and all that have been merged into it.
func family(n string) string {
	return `(SELECT ` + n + `::text UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = ` + n + `)`
}

// Record reads what undoing a merge of two devices will need. The devices have to be locked.
func (t *Tx) Record(ctx context.Context, stays, goes identity.DeviceID) (*Record, error) {
	r := &Record{Version: recordVersion}
	both := `IN (SELECT * FROM ` + family("$2") + ` a UNION ALL SELECT * FROM ` + family("$3") + ` b)`
	rows, err := t.Query(ctx, `SELECT `+bindingColumns+` FROM bindings b WHERE b.org_id = $1 AND b.device_id `+both+` ORDER BY b.binding_id COLLATE "C"`, t.org, stays, goes)
	if r.Held, err = collect(rows, err, "the bindings of two devices", scanBinding); err != nil {
		return nil, err
	}
	rows, err = t.Query(ctx, `SELECT * FROM `+family("$2")+` f ORDER BY 1`, t.org, goes)
	if r.Goes, err = collect(rows, err, "the parts of a device", pgx.RowTo[identity.DeviceID]); err != nil {
		return nil, err
	}
	rows, err = t.Query(ctx, `SELECT day::timestamp AT TIME ZONE 'UTC' FROM device_days WHERE org_id = $1 AND device_id = $2 ORDER BY day`, t.org, stays)
	if r.Days, err = collect(rows, err, "the days of a device", func(row pgx.CollectableRow) (day time.Time, err error) {
		err = row.Scan(&day)
		return day.UTC(), err
	}); err != nil {
		return nil, err
	}
	for table, into := range map[string]*[]json.RawMessage{"passive_services": &r.Announced, "enrichment_settings": &r.Scans} {
		rows, err = t.Query(ctx, `SELECT to_jsonb(x) FROM `+table+` x WHERE x.org_id = $1 AND x.device_id `+both+` ORDER BY x.device_id`, t.org, stays, goes)
		if *into, err = collect(rows, err, table, pgx.RowTo[json.RawMessage]); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// lateFor is how long after something was seen it can still arrive, and be written down as if it had been known before
// a merge.
const lateFor = EvidenceKept

// Bindings implements identity.UndoLoader. The history has less to say of each: evidence can't change those any more.
func (t *Tx) Bindings(ctx context.Context, _ identity.OrgID, ids []identity.BindingID, device identity.DeviceID, since time.Time) (current, archived []identity.Binding, err error) {
	list := make([]string, len(ids))
	for i, id := range ids {
		list[i] = string(id)
	}
	rows, err := t.Query(ctx, `
		WITH wanted AS (
			SELECT binding_id FROM bindings WHERE org_id = $1 AND (binding_id = ANY ($2) OR device_id = $3)
			UNION SELECT o.binding_id FROM (
				SELECT address_space_id, ip FROM bindings WHERE org_id = $1 AND binding_id = ANY ($2)
				UNION SELECT address_space_id, ip FROM binding_history WHERE org_id = $1 AND binding_id = ANY ($2)) k
			JOIN bindings o ON o.org_id = $1 AND o.address_space_id = k.address_space_id AND o.ip = k.ip AND o.closed_at IS NULL)
		SELECT `+bindingColumns+` FROM wanted JOIN bindings b ON b.org_id = $1 AND b.binding_id = wanted.binding_id ORDER BY b.binding_id COLLATE "C"`, t.org, list, device)
	if current, err = collect(rows, err, "the bindings of a merge", scanBinding); err != nil {
		return nil, nil, err
	}
	rows, err = t.Query(ctx, `
		SELECT `+bindingColumns+` FROM (
			SELECT binding_id, address_space_id, ip, mac, earlier_macs, device_id, 0::bigint AS generation, NULL::timestamptz AS generation_at, opened_at, closed_at,
				close_reason, false AS contested, CASE WHEN mac IS NOT NULL THEN last_observed END AS last_bound, last_observed, last_confirmed_alive,
				interval '0' AS source_interval, '[]'::jsonb AS seen, sources, lookups, '{}'::jsonb AS blame, '' AS visitor_network_id
			FROM binding_history WHERE org_id = $1 AND (binding_id = ANY ($2) OR device_id = $3 AND closed_at >= $4)) b ORDER BY b.binding_id COLLATE "C"`,
		t.org, list, device, since.Add(-lateFor))
	if archived, err = collect(rows, err, "the old bindings of a merge", scanBinding); err != nil {
		return nil, nil, err
	}
	return current, archived, nil
}

// Undoing has the next Write put back what the record of a merge says. r can be nil. merged is when that was.
func (t *Tx) Undoing(r *Record, merged, now time.Time) {
	t.undoing, t.undoneAt, t.mergedAt, t.changedSince = r, now, merged, time.Time{}
	if r != nil {
		t.changedSince = merged.Add(-lateFor)
	}
}

// MergedAt is when the merge was that's being undone, also if there's no record of it. It's zero if none is.
func (t *Tx) MergedAt() time.Time { return t.mergedAt }

// ChangedSince says from when on a merge that's being undone can have changed whose something is: from a while before it,
// because evidence can arrive late. What's older still has the ID of the device that it was found on. It's zero if
// anything can be the other one's. With years of history, that makes the difference between a moment and ten seconds, in
// which nobody else can work with the devices.
func (t *Tx) ChangedSince() time.Time { return t.changedSince }

// writeArchived changes bindings in the history. That only happens if somebody undoes a merge.
func (t *Tx) writeArchived(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Archived) == 0 {
		return nil
	}
	rows := each(ch.Archived, func(b identity.Binding) bindingRow { return fromBinding(string(t.org), b) })
	const from = `FROM jsonb_populate_recordset(NULL::bindings, $2) x`
	if _, err := t.exec(ctx, "old bindings", `UPDATE binding_history h SET mac = x.mac, earlier_macs = x.earlier_macs, device_id = x.device_id, opened_at = x.opened_at, closed_at = x.closed_at,
			close_reason = x.close_reason, last_observed = x.last_observed, last_confirmed_alive = x.last_confirmed_alive, sources = x.sources, lookups = x.lookups
		`+from+` WHERE h.org_id = $1 AND h.binding_id = x.binding_id`, rows); err != nil {
		return err
	}
	_, err := t.exec(ctx, "new old bindings", `INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at,
			close_reason, last_observed, last_confirmed_alive, sources, lookups)
		SELECT $1::text, binding_id, address_space_id, ip, mac, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, last_confirmed_alive, sources, lookups
		`+from+` WHERE NOT EXISTS (SELECT 1 FROM binding_history h WHERE h.org_id = $1 AND h.binding_id = x.binding_id)`, rows)
	return err
}

// holder is an SQL query for who had an address at some time: device_id, as the device that it's a part of now,
// generation and contested. It's empty if nobody knows. All three are expressions. Of several, it's the one that was
// seen there then, or else the last one that began, and of those the one with the lowest ID.
func holder(space, ip, at string) string {
	return `SELECT coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = h.device_id), h.device_id) AS device_id, h.generation, h.contested, h.mac
		FROM (SELECT device_id, mac, opened_at, closed_at, last_held, binding_id, generation, contested FROM bindings
				WHERE org_id = $1 AND address_space_id = ` + space + ` AND ip = ` + ip + ` AND close_reason IS DISTINCT FROM 'contested' AND device_id IS NOT NULL
			UNION ALL SELECT device_id, mac, opened_at, closed_at, last_observed, binding_id, NULL, false FROM binding_history
				WHERE org_id = $1 AND address_space_id = ` + space + ` AND ip = ` + ip + ` AND close_reason <> 'contested' AND device_id IS NOT NULL AND closed_at >= ` + at + `) h
		WHERE h.opened_at <= ` + at + ` AND (h.closed_at IS NULL OR h.closed_at >= ` + at + `)
		ORDER BY h.closed_at IS NULL OR h.last_held >= ` + at + ` DESC, h.opened_at DESC, h.binding_id COLLATE "C" LIMIT 1`
}

// Announcer is an SQL query for whose an announcement was that was last heard at an address at some time: a MAC address, or if
// that isn't known, the address itself, since that's all that such a device is known by. Both are text. It's empty if nobody
// knows. All three are expressions.
//
// Everything that asks this has to ask it here, or what one of two merged devices says would end the other one's. While they're
// one, an address of one can go on with the other's MAC address. So what the first merge since then has in its record comes
// first. Once they're two again, each has its own addresses, and then holder says the same.
func Announcer(space, ip, at string) string {
	return `SELECT a.who FROM (
			SELECT coalesce(nullif(b."MAC", ''), host(` + ip + `)) AS who, d.decided_at AS known FROM device_decisions d
				CROSS JOIN LATERAL jsonb_to_recordset(CASE jsonb_typeof(d.record -> 'Held') WHEN 'array' THEN d.record -> 'Held' ELSE '[]' END) b ("MAC" text, "Addr" jsonb, "OpenedAt" timestamptz, "ClosedAt" timestamptz, "CloseReason" text)
				WHERE d.org_id = $1 AND d.record IS NOT NULL AND d.undone_at IS NULL AND d.decided_at >= ` + at + ` AND b."Addr" ->> 'Space' = ` + space + ` AND b."Addr" ->> 'IP' = host(` + ip + `)
					AND b."CloseReason" IS DISTINCT FROM 'contested' AND b."OpenedAt" <= ` + at + ` AND (b."ClosedAt" < '1970-01-01' OR b."ClosedAt" >= ` + at + `)
			UNION ALL SELECT coalesce(w.mac::text, host(` + ip + `)), 'infinity' FROM (` + holder(space, ip, at) + `) w) a
		ORDER BY a.known LIMIT 1`
}

// IsMerged is an SQL condition: that somebody could still undo a merge into a device, an expression.
func IsMerged(device string) string {
	return `EXISTS (SELECT 1 FROM device_decisions d WHERE d.org_id = $1 AND d.record IS NOT NULL AND d.undone_at IS NULL
		AND coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.device_id), d.device_id) = ` + device + `)`
}

// WentAlong is an SQL condition for a row x about something at an address, for when a part of the device $2 has
// become the device $3: whether that's the one that had the address at a time, an expression. If nobody knows who had
// it, it stays where it is.
func WentAlong(at string) string {
	return `x.org_id = $1 AND x.device_id IN ` + parts + ` AND $3 = (SELECT w.device_id FROM (` + holder("x.address_space_id", "x.ip", at) + `) w)`
}

// PastWentAlong is WentAlong as a whole SQL statement, for the history of what was found at addresses: a table with last_seen,
// and with ended_at, which has to be $4 or later. where is one more condition for a row x.
//
// The history can be years long. Looking up who had the address for each of its rows takes ten seconds then, and nobody
// else can work with the device for that long. So this reads all that had one of the addresses first, and compares them at
// once. Nobody else changes these rows meanwhile, because the devices are locked.
func PastWentAlong(table, where string) string {
	const its = ` IS DISTINCT FROM 'contested' AND b.device_id IS NOT NULL`
	mine := `x.org_id = $1 AND x.device_id IN ` + parts + ` AND x.ended_at >= $4`
	return `
		WITH theirs AS MATERIALIZED (SELECT address_space_id, ip FROM bindings WHERE org_id = $1 AND device_id IN ` + family("$3") + `
				UNION SELECT address_space_id, ip FROM binding_history WHERE org_id = $1 AND device_id IN ` + family("$3") + `),
			had AS MATERIALIZED (SELECT b.address_space_id, b.ip, b.device_id, b.opened_at, b.closed_at, b.last_held, b.binding_id FROM theirs t
					JOIN bindings b ON b.org_id = $1 AND b.address_space_id = t.address_space_id AND b.ip = t.ip WHERE b.close_reason` + its + `
				UNION ALL SELECT b.address_space_id, b.ip, b.device_id, b.opened_at, b.closed_at, b.last_observed, b.binding_id FROM theirs t
					JOIN binding_history b ON b.org_id = $1 AND b.address_space_id = t.address_space_id AND b.ip = t.ip WHERE b.close_reason` + its + `),
			-- In the same order as in holder.
			who AS MATERIALIZED (SELECT DISTINCT ON (x.tableoid, x.ctid) x.tableoid AS part, x.ctid AS place, h.device_id FROM ` + table + ` x
				JOIN had h ON h.address_space_id = x.address_space_id AND h.ip = x.ip AND h.opened_at <= x.last_seen AND (h.closed_at IS NULL OR h.closed_at >= x.last_seen)
				WHERE ` + mine + `
				ORDER BY x.tableoid, x.ctid, h.closed_at IS NULL OR h.last_held >= x.last_seen DESC, h.opened_at DESC, h.binding_id COLLATE "C")
		UPDATE ` + table + ` x SET device_id = $3 FROM who
			WHERE ` + mine + ` AND x.tableoid = who.part AND x.ctid = who.place AND who.device_id IN ` + family("$3") + ` AND (` + where + `)`
}

// OpenPorts is an SQL statement that has the ports that workers found open go with whoever had their address when they were
// last seen, after a part of the device $2 has become the device $3. Everybody else finds them by the address and the
// generation of the binding, so that has to be right too, also for what stays. If several use the address, nobody can
// say whose they are.
func OpenPorts() string { return atAddresses("active_services", "transport", "port") }

// Sites is OpenPorts for the sites of web servers.
func Sites() string { return atAddresses("web_sites", "name") }

// atAddresses is OpenPorts for a table with what was found at addresses. key is what tells its rows apart besides the address.
func atAddresses(table string, key ...string) string {
	return `UPDATE ` + table + ` s SET device_id = w.device_id, generation = coalesce(w.generation, s.generation)
		FROM ` + table + ` x CROSS JOIN LATERAL (` + holder("x.address_space_id", "x.ip", "x.last_seen") + `) w
		WHERE s.org_id = $1 AND x.org_id = $1 AND (x.address_space_id, x.ip, x.` + strings.Join(key, ", x.") + `) = (s.address_space_id, s.ip, s.` + strings.Join(key, ", s.") + `)
			AND (x.device_id IN ` + family("$2") + ` OR x.device_id IN ` + family("$3") + `)
			AND w.device_id IN ($2, $3) AND NOT w.contested AND (s.device_id, s.generation) IS DISTINCT FROM (w.device_id, coalesce(w.generation, s.generation))`
}

// putBackAnnounced gives each device what it had announced before a merge, if the other one's announcement has taken its
// place since. What has ended or expired by now stays that way, and so does what it has announced again.
func (t *Tx) putBackAnnounced(ctx context.Context, p identity.Parting) error {
	// There can be an older merge of either, and whose ending it was follows from the address. So both need them all.
	if _, err := t.Exec(ctx, `
		INSERT INTO ended_announcements AS o (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, last_seen)
			SELECT org_id, $3, protocol, transport, port, instance, address_space_id, ip, last_seen FROM ended_announcements WHERE org_id = $1 AND device_id = $2
			ON CONFLICT (org_id, device_id, protocol, port, transport, instance, address_space_id, ip) DO UPDATE SET last_seen = greatest(o.last_seen, EXCLUDED.last_seen)`, t.org, p.From, p.To); err != nil {
		return fmt.Errorf("inventory: copying what a device had taken back: %w", err)
	}
	if len(t.undoing.Announced) == 0 {
		return nil
	}
	const recorded = `SELECT r.*, CASE WHEN r.device_id = ANY ($4) THEN $3 ELSE $2 END AS owner
		FROM jsonb_array_elements($5::jsonb) j CROSS JOIN LATERAL jsonb_populate_record(NULL::passive_services, j) r`
	const same = `(o.protocol, o.port, o.transport, o.instance) = (r.protocol, r.port, r.transport, r.instance)`
	goes := texts(t.undoing.Goes)
	list, err := json.Marshal(t.undoing.Announced)
	if err != nil {
		return fmt.Errorf("inventory: %w", err)
	}
	for _, sql := range []string{
		// Nothing has changed since, so there's nothing to work out.
		`UPDATE passive_services o SET device_id = r.owner FROM (` + recorded + `) r WHERE o.org_id = $1 AND o.device_id = $2 AND r.owner = $3 AND ` + same + ` AND o.last_seen = r.last_seen AND o.ip = r.ip
			AND NOT EXISTS (SELECT 1 FROM passive_services n WHERE n.org_id = $1 AND n.device_id = r.owner AND (n.protocol, n.port, n.transport, n.instance) = (r.protocol, r.port, r.transport, r.instance))
			AND $6::timestamptz IS NOT NULL`,
		`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, expires_at)
			SELECT DISTINCT ON (r.owner, r.protocol, r.port, r.transport, r.instance) $1::text, r.owner, r.protocol, r.transport, r.port, r.instance, r.address_space_id, r.ip, r.data, r.fields, r.reporter, r.first_seen, r.last_seen, r.expires_at
			FROM (` + recorded + `) r JOIN address_spaces k ON k.org_id = $1 AND k.address_space_id = r.address_space_id
			WHERE (r.expires_at IS NULL OR r.expires_at > $6)
				AND NOT EXISTS (SELECT 1 FROM ended_announcements o
					WHERE o.org_id = $1 AND (o.device_id IN ` + family("$2") + ` OR o.device_id IN ` + family("$3") + `) AND ` + same + ` AND o.last_seen >= r.last_seen AND ((o.address_space_id, o.ip, o.last_seen) = (r.address_space_id, r.ip, r.last_seen)
						OR (` + Announcer("o.address_space_id", "o.ip", "o.last_seen") + `) = (` + Announcer("r.address_space_id", "r.ip", "r.last_seen") + `)))
			ORDER BY r.owner, r.protocol, r.port, r.transport, r.instance, r.last_seen DESC
			ON CONFLICT DO NOTHING`,
	} {
		if _, err := t.Exec(ctx, sql, t.org, p.From, p.To, goes, list, t.undoneAt); err != nil {
			return fmt.Errorf("inventory: putting back what a device had announced: %w", err)
		}
	}
	return nil
}

// recorded is an SQL query for the announcements that are in the record of a merge which somebody could undo, with the
// device that they'd be taken out of.
const recorded = `SELECT coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.device_id), d.device_id) AS of,
		r.protocol, r.transport, r.port, r.instance, r.address_space_id, r.ip, r.last_seen
	FROM device_decisions d CROSS JOIN LATERAL jsonb_array_elements(CASE jsonb_typeof(d.record -> 'Announced') WHEN 'array' THEN d.record -> 'Announced' ELSE '[]' END) j
	CROSS JOIN LATERAL jsonb_populate_record(NULL::passive_services, j) r WHERE d.org_id = $1 AND d.record IS NOT NULL AND d.undone_at IS NULL`

// Announced is what a device has announced at an address, and until when that was true.
type Announced struct {
	Device, Protocol, Transport string
	Port                        int
	Instance, Space             string
	IP                          netip.Addr
	Last                        time.Time
}

// maxEnded is at how many addresses it's kept for one device that something has ended. With more, it counts for all.
const maxEnded = 1000

// Ended notes which announcements have ended, if the record of a merge has the same. Undoing the merge doesn't bring those
// back. It needn't be in the history: that has a limit for each day.
func (t *Tx) Ended(ctx context.Context, list []Announced) error {
	return t.ended(ctx, `SELECT DISTINCT ON (1, 2, 3, 4, 5, 6, 7) x."Device", x."Protocol", x."Transport", x."Port", x."Instance", x."Space", x."IP", x."Last"
		FROM jsonb_to_recordset($2::jsonb) x ("Device" text, "Protocol" text, "Transport" text, "Port" integer, "Instance" text, "Space" text, "IP" inet, "Last" timestamptz)
		JOIN r ON r.of = x."Device" AND (r.protocol, r.transport, r.port, r.instance) = (x."Protocol", x."Transport", x."Port", x."Instance") ORDER BY 1, 2, 3, 4, 5, 6, 7, x."Last" DESC`, list)
}

// RecordedAt returns the addresses at which the records of merges have an announcement. It needn't be among the current
// ones: another one can have taken its place.
func (t *Tx) RecordedAt(ctx context.Context, protocol, space, instance string) ([]netip.Addr, error) {
	rows, err := t.Query(ctx, `WITH r AS MATERIALIZED (`+recorded+`) SELECT DISTINCT ip FROM r WHERE protocol = $2 AND address_space_id = $3 AND instance = $4`, t.org, protocol, space, instance)
	return collect(rows, err, "where a merged device had announced something", pgx.RowTo[netip.Addr])
}

// Goodbye is the same for a service that isn't there by itself any more, because the other device has announced the same
// since. ips are where it could have been. mac is who has said so, or nil if that's not known. It only speaks for what
// it had announced itself, wherever it is by now.
func (t *Tx) Goodbye(ctx context.Context, protocol, space, instance string, ips []netip.Addr, mac any, at time.Time) error {
	return t.ended(ctx, `SELECT DISTINCT r.of, r.protocol, r.transport, r.port, r.instance, r.address_space_id, r.ip, r.last_seen FROM r
		WHERE r.protocol = $2 AND r.address_space_id = $3 AND r.instance = $4 AND r.ip = ANY ($5::inet[]) AND r.last_seen <= $7
			AND ($6::text IS NULL OR $6 = (`+Announcer("r.address_space_id", "r.ip", "r.last_seen")+`))`, protocol, space, instance, ips, mac, at)
}

func (t *Tx) ended(ctx context.Context, which string, args ...any) error {
	if _, err := t.Exec(ctx, `
		WITH r AS MATERIALIZED (`+recorded+`),
			x (device_id, protocol, transport, port, instance, address_space_id, ip, last_seen) AS (`+which+`),
			many AS MATERIALIZED (SELECT device_id FROM ended_announcements WHERE org_id = $1 AND device_id IN (SELECT device_id FROM x) GROUP BY 1 HAVING count(*) >= `+strconv.Itoa(maxEnded)+`)
		INSERT INTO ended_announcements AS o (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, last_seen)
			SELECT $1::text, x.device_id, x.protocol, x.transport, x.port, x.instance, x.address_space_id, CASE WHEN x.device_id IN (SELECT device_id FROM many) THEN '0.0.0.0' ELSE x.ip END AS at, max(x.last_seen)
			FROM x GROUP BY 2, 3, 4, 5, 6, 7, 8
			ON CONFLICT (org_id, device_id, protocol, port, transport, instance, address_space_id, ip) DO UPDATE SET last_seen = greatest(o.last_seen, EXCLUDED.last_seen)`,
		append([]any{t.org}, args...)...); err != nil {
		return fmt.Errorf("inventory: noting that what a merged device had announced has ended: %w", err)
	}
	return nil
}

// ForgetMerged takes out of the records of merges what undoing them could no longer put back: addresses whose history has
// expired, and announcements that have ended. Without that, those would be kept for as long as nobody undoes the merge.
// It does the same for the addresses that two devices shared before a time.
func (s *Store) ForgetMerged(ctx context.Context, org identity.OrgID, now, history time.Time) error {
	if _, err := s.pool.Exec(ctx, `
		WITH parts AS (SELECT d.decision_id, ARRAY(SELECT o.id FROM (SELECT coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = d.device_id), d.device_id) AS id) n
				CROSS JOIN LATERAL (SELECT n.id UNION ALL SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.new_device_id = n.id) o) AS ids,
				CASE jsonb_typeof(d.record -> 'Held') WHEN 'array' THEN d.record -> 'Held' ELSE '[]' END AS held,
				CASE jsonb_typeof(d.record -> 'Announced') WHEN 'array' THEN d.record -> 'Announced' ELSE '[]' END AS announced
			FROM device_decisions d WHERE d.org_id = $1 AND d.record IS NOT NULL AND d.decided_at < $2),
		stays AS (SELECT p.decision_id, p.held, p.announced,
			coalesce((SELECT jsonb_agg(h.x ORDER BY h.n) FROM jsonb_array_elements(p.held) WITH ORDINALITY h (x, n)
				WHERE EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.binding_id = h.x ->> 'ID') OR EXISTS (SELECT 1 FROM binding_history b WHERE b.org_id = $1 AND b.binding_id = h.x ->> 'ID')), '[]') AS held_now,
			coalesce((SELECT jsonb_agg(h.x ORDER BY h.n) FROM jsonb_array_elements(p.announced) WITH ORDINALITY h (x, n) CROSS JOIN LATERAL jsonb_populate_record(NULL::passive_services, h.x) r
				WHERE (r.expires_at IS NULL OR r.expires_at > $3)
					AND NOT EXISTS (SELECT 1 FROM ended_announcements o WHERE o.org_id = $1 AND o.device_id = ANY (p.ids) AND (o.protocol, o.port, o.transport, o.instance) = (r.protocol, r.port, r.transport, r.instance)
						AND o.last_seen >= r.last_seen AND (o.last_seen < $4 OR o.ip = '0.0.0.0' OR (o.address_space_id, o.ip) = (r.address_space_id, r.ip)))
					AND (r.last_seen >= $4 OR EXISTS (SELECT 1 FROM passive_services o WHERE o.org_id = $1 AND o.device_id = ANY (p.ids) AND (o.protocol, o.port, o.transport, o.instance) = (r.protocol, r.port, r.transport, r.instance)))), '[]') AS announced_now
			FROM parts p)
		UPDATE device_decisions d SET record = d.record || jsonb_build_object('Held', s.held_now, 'Announced', s.announced_now) FROM stays s
			WHERE d.org_id = $1 AND d.decision_id = s.decision_id AND d.record IS NOT NULL AND (s.held_now <> s.held OR s.announced_now <> s.announced)`, org, now.Add(-EvidenceKept), now, history); err != nil {
		return fmt.Errorf("inventory: forgetting what was before old merges: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `WITH r AS MATERIALIZED (`+recorded+`)
		DELETE FROM ended_announcements e WHERE e.org_id = $1 AND NOT EXISTS (SELECT 1 FROM r WHERE r.of = coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = e.device_id), e.device_id)
			AND (r.protocol, r.transport, r.port, r.instance) = (e.protocol, e.transport, e.port, e.instance))`, org); err != nil {
		return fmt.Errorf("inventory: forgetting which announcements have ended: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE device_decisions d SET shared = (SELECT jsonb_agg(x) FROM jsonb_array_elements(d.shared) x WHERE (x ->> 'to')::timestamptz >= $2)
		WHERE d.org_id = $1 AND d.shared IS NOT NULL AND EXISTS (SELECT 1 FROM jsonb_array_elements(d.shared) x WHERE (x ->> 'to')::timestamptz < $2)`, org, history); err != nil {
		return fmt.Errorf("inventory: forgetting the addresses that two devices shared: %w", err)
	}
	return nil
}

// joined has the devices that became a part of From while To was one lead to To, if what they were is To's: one that was
// only known by its address until somebody saw To's MAC there, and one that somebody had split off from the two together,
// and put back.
func (t *Tx) joined(ctx context.Context, p identity.Parting) error {
	// For whoever had nothing but an address, what counts is who had that when it joined.
	theirsWas := `(SELECT w.device_id FROM (` + holder("a.address_space_id", "a.ip", "d.status_at") + `) w)`
	if _, err := t.Exec(ctx, `
		WITH theirs AS (SELECT d.device_id FROM device_aliases a JOIN devices d ON d.org_id = $1 AND d.device_id = a.old_device_id
				WHERE a.org_id = $1 AND a.new_device_id = $2 AND d.merged_into = $2 AND d.status_at >= $4 AND (
					d.kind = 'provisional' AND a.ip IS NOT NULL AND $3 = `+theirsWas+`
					OR EXISTS (SELECT 1 FROM device_decisions s CROSS JOIN LATERAL jsonb_array_elements(CASE jsonb_typeof(s.had -> 'MACs') WHEN 'array' THEN s.had -> 'MACs' ELSE '[]' END) h
						JOIN device_macs m ON m.org_id = $1 AND m.device_id = $3 AND m.mac = (h ->> 'MAC')::macaddr AND m.address_space_id IN ('', h ->> 'Space')
						WHERE s.org_id = $1 AND s.kind = 'split' AND s.other_device_id = d.device_id AND s.undone_at >= $4))),
			lead AS (UPDATE device_aliases a SET new_device_id = $3 FROM theirs WHERE a.org_id = $1 AND a.new_device_id = $2
				AND (a.old_device_id = theirs.device_id OR a.old_device_id IN (SELECT device_id FROM devices WHERE org_id = $1 AND merged_into = theirs.device_id)))
		UPDATE devices d SET merged_into = $3 FROM theirs WHERE d.org_id = $1 AND d.device_id = theirs.device_id`, t.org, p.From, p.To, p.Merged); err != nil {
		return fmt.Errorf("inventory: moving the devices that had joined a merged one: %w", err)
	}
	return nil
}

// writeWhenSeen writes down on which days each of the two was seen, since they were one. See identity.Parting.
func (t *Tx) writeWhenSeen(ctx context.Context, p identity.Parting) error {
	days := func(list []time.Time) []string {
		return each(list, func(day time.Time) string { return day.UTC().Format(time.DateOnly) })
	}
	for _, x := range []struct {
		id   identity.DeviceID
		days []time.Time
	}{{p.To, p.Took}, {p.From, p.Kept}} {
		if _, err := t.Exec(ctx, `INSERT INTO device_days (org_id, device_id, day)
			SELECT $1::text, $4::text, u.day FROM unnest($5::date[]) u (day) WHERE EXISTS (SELECT 1 FROM device_days d WHERE d.org_id = $1 AND d.day = u.day AND (d.device_id IN `+family("$2")+` OR d.device_id IN `+family("$3")+`))
				OR EXISTS (SELECT 1 FROM device_older_days d WHERE d.org_id = $1 AND u.day = ANY (d.days) AND (d.device_id IN `+family("$2")+` OR d.device_id IN `+family("$3")+`))
			ON CONFLICT DO NOTHING`, t.org, p.From, p.To, x.id, days(x.days)); err != nil {
			return fmt.Errorf("inventory: writing down when a device was seen: %w", err)
		}
	}
	for _, sql := range []string{
		`DELETE FROM device_days WHERE org_id = $1 AND device_id = $2 AND day = ANY ($3::date[])`,
		`DELETE FROM device_older_days WHERE org_id = $1 AND device_id = $2 AND days <@ $3::date[]`,
		`UPDATE device_older_days SET days = ARRAY(SELECT d FROM unnest(days) d WHERE d <> ALL ($3::date[]) ORDER BY d) WHERE org_id = $1 AND device_id = $2 AND days && $3::date[]`,
	} {
		if _, err := t.Exec(ctx, sql, t.org, p.From, days(p.Left)); err != nil {
			return fmt.Errorf("inventory: taking back when a device was seen: %w", err)
		}
	}
	return nil
}
