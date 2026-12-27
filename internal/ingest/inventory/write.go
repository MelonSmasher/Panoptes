package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// Write writes what the engine changed, with an event, an index trigger or a request for a look
// at a device, for whatever calls for one. It fails with ErrConflict if a device isn't what it was when it was read.
func (t *Tx) Write(ctx context.Context, ch *identity.Changes) error {
	// Devices first, because the other rows refer to them.
	for _, step := range []func(context.Context, *identity.Changes) error{
		t.writeDevices, t.writeMACs, t.nobodysChoices, t.writeNames, t.writeAliases,
		t.writeAddresses, t.writeBindings, t.choicesThatWait, t.writeArchived, t.writePartings, t.writeParted, t.writeAnswers, t.writeSightings, t.writeDays, t.writeRouters,
	} {
		if err := step(ctx, ch); err != nil {
			return err
		}
	}
	for _, d := range ch.Devices {
		if d.Reindex {
			t.reindexed[string(d.Device.ID)] = true
			t.out.IndexDevice(string(t.org), string(d.Device.ID))
		}
	}
	if err := t.writeUnwatched(ctx, ch); err != nil {
		return err
	}
	if err := t.writeDisputes(ctx, ch); err != nil {
		return err
	}
	strange, err := t.strangers(ctx, ch)
	if err != nil {
		return err
	}
	kept, ours, err := t.keptAmong(ctx, ch)
	if err != nil {
		return err
	}
	for _, ev := range ch.Events {
		if !ev.VisitorSince.IsZero() && ours[string(ev.Device)] {
			continue // somebody has said that it belongs here, so it isn't new to them
		}
		ev.Baseline = ev.Baseline || strange[string(ev.Device)]
		msg, err := event(ev)
		if err != nil {
			return err
		}
		// Also if it isn't one any more by the end of the batch.
		if ev.Visitor && !kept[string(ev.Device)] {
			quieten(msg)
		}
		if err := t.twoCards(ctx, ev, msg); err != nil {
			return err
		}
		t.Event(msg)
	}
	if t.cfg.Enrich != nil {
		for _, r := range ch.Enrich {
			if err := t.cfg.Enrich(ctx, t.Tx, t.org, r); err != nil {
				return err
			}
		}
	}
	return nil
}

const (
	// oneRound is how far apart the answers of a host's two cards can be. They answer the same question.
	oneRound = time.Minute
	// firstLook is how long after a device was first seen something about it can still have been like that before.
	firstLook = time.Hour
)

// twoCards adds to a conflict at which other addresses the same two devices answer in turns. See the decision
// record about two network cards for what that means. If both were there when their network was first looked at,
// and it was like that then, it's no news.
func (t *Tx) twoCards(ctx context.Context, ev identity.Event, msg *eventsv1.Event) error {
	if ev.Type != identity.EventIPConflict || ev.Disputed || ev.Router != "" {
		return nil
	}
	var both []string
	for _, h := range ev.Hosts {
		if h.Device == "" {
			return nil // a virtual gateway
		}
		if !slices.Contains(both, string(h.Device)) {
			both = append(both, string(h.Device))
		}
	}
	if len(both) != 2 {
		return nil
	}
	rows, _ := t.Query(ctx, `
		SELECT a.ip FROM (SELECT ip, min(opened_at) AS since, max(last_held) AS until FROM bindings
				WHERE org_id = $1 AND device_id = $2 AND address_space_id = $4 AND family(ip) = 4 AND last_held > $6::timestamptz - interval '1 day' GROUP BY ip) a
			JOIN (SELECT ip, min(opened_at) AS since, max(last_held) AS until FROM bindings
				WHERE org_id = $1 AND device_id = $3 AND address_space_id = $4 AND family(ip) = 4 AND last_held > $6::timestamptz - interval '1 day' GROUP BY ip) b ON b.ip = a.ip
		WHERE a.ip <> $5 AND greatest(a.since, b.since) <= least(a.until, b.until) + $7::interval ORDER BY a.ip`,
		t.org, both[0], both[1], ev.Space, ev.IP, ev.At, oneRound)
	also, err := pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if err != nil {
		return fmt.Errorf("inventory: looking for other addresses that two devices share: %w", err)
	}
	if len(also) == 0 {
		return nil
	}
	for _, ip := range also {
		c := msg.GetDeviceIpConflict()
		c.AlsoIps = append(c.AlsoIps, ip.Unmap().AsSlice())
	}
	if msg.GetBaseline() {
		return nil
	}
	if err := t.QueryRow(ctx, `SELECT max(d.first_seen) + $4::interval > $3 AND NOT EXISTS (SELECT 1 FROM events e
				WHERE e.org_id = $1 AND e.device_id = ANY ($2) AND e.type = 'device.new' AND NOT e.baseline)
			FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, t.org, both, ev.At, firstLook).Scan(&msg.Baseline); err != nil {
		return fmt.Errorf("inventory: finding out if two devices were always there: %w", err)
	}
	return nil
}

// strangers returns which of the devices with events aren't the organization's. Whether they come, go or
// change is of no interest to anybody.
func (t *Tx) strangers(ctx context.Context, ch *identity.Changes) (map[string]bool, error) {
	var ids []string
	for _, ev := range ch.Events {
		if !ev.Baseline && ev.Device != "" {
			ids = append(ids, string(ev.Device))
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, _ := t.Query(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY($2) AND `+Stranger, t.org, ids)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("inventory: finding out which devices are the organization's: %w", err)
	}
	strange := map[string]bool{}
	for _, id := range list {
		strange[id] = true
	}
	return strange, nil
}

// exec runs a statement whose second parameter is a list of rows, as JSON. It returns how
// many rows it wrote.
func (t *Tx) exec(ctx context.Context, what, sql string, rows any, args ...any) (int, error) {
	list, err := json.Marshal(rows)
	if err != nil {
		return 0, fmt.Errorf("inventory: %s: %w", what, err)
	}
	tag, err := t.Exec(ctx, sql, append([]any{t.org, list}, args...)...)
	if err != nil {
		return 0, fmt.Errorf("inventory: writing %s: %w", what, err)
	}
	return int(tag.RowsAffected()), nil
}

// writeUnwatched notes who had seen the devices last that have just become stale, if nobody is
// left to look for them. It only means something while a device is stale.
func (t *Tx) writeUnwatched(ctx context.Context, ch *identity.Changes) error {
	for _, ev := range ch.Events {
		if ev.Type != identity.EventStale {
			continue
		}
		by := ev.Unwatched
		if by == nil {
			by = []string{}
		}
		if _, err := t.Exec(ctx, `UPDATE devices SET unwatched_by = $3 WHERE org_id = $1 AND device_id = $2 AND unwatched_by <> $3`, t.org, ev.Device, by); err != nil {
			return fmt.Errorf("inventory: noting who had watched a device: %w", err)
		}
	}
	return nil
}

// writeDevices writes the devices themselves. Where one is comes from the evidence, and that can be from before
// somebody deleted the site. Then the device has none, like all the others that were there.
func (t *Tx) writeDevices(ctx context.Context, ch *identity.Changes) error {
	var added, changed []deviceRow
	var ids []string
	var bases []int64
	for _, d := range ch.Devices {
		row := fromDevice(d.Device)
		if d.BaseVersion == 0 {
			added = append(added, row)
			continue
		}
		changed, ids, bases = append(changed, row), append(ids, row.ID), append(bases, d.BaseVersion)
	}
	if len(added) > 0 {
		if _, err := t.exec(ctx, "new devices", `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized,
				site_id, site_at, first_seen, last_seen, last_confirmed_alive, indexed_last_seen, claim_broken, conflicts, merged_into, visitor_since, joined_at, unplaced, untold)
			SELECT $1::text, device_id, version, kind, status, status_at, randomized,
				s.site_id, site_at, first_seen, last_seen, last_confirmed_alive, indexed_last_seen, claim_broken, conflicts, merged_into, visitor_since, joined_at, unplaced, untold
			FROM jsonb_populate_recordset(NULL::devices, $2) r LEFT JOIN sites s ON s.org_id = $1 AND s.site_id = r.site_id`, added); err != nil {
			return err
		}
	}
	if len(changed) == 0 {
		return nil
	}
	list, err := json.Marshal(changed)
	if err != nil {
		return fmt.Errorf("inventory: devices: %w", err)
	}
	// Often it's only one of the device's MACs that has news. Then its own row isn't written again.
	var n int
	if err := t.QueryRow(ctx, `WITH x AS MATERIALIZED (SELECT r.*, base.version AS was, s.site_id AS site FROM jsonb_populate_recordset(NULL::devices, $2) r
				JOIN unnest($3::text[], $4::bigint[]) AS base (device_id, version) ON base.device_id = r.device_id
				LEFT JOIN sites s ON s.org_id = $1 AND s.site_id = r.site_id),
			put AS (UPDATE devices d SET version = x.version, kind = x.kind, status = x.status, status_at = x.status_at,
					randomized = x.randomized, site_id = x.site, site_at = x.site_at, first_seen = x.first_seen, last_seen = x.last_seen,
					last_confirmed_alive = x.last_confirmed_alive, indexed_last_seen = x.indexed_last_seen, claim_broken = x.claim_broken,
					conflicts = x.conflicts, merged_into = x.merged_into, visitor_since = x.visitor_since, alerted_until = CASE WHEN x.visitor_since IS NOT NULL THEN d.alerted_until END, joined_at = x.joined_at, unplaced = x.unplaced, untold = x.untold
				FROM x WHERE d.org_id = $1 AND d.device_id = x.device_id AND d.version = x.was
					AND (d.version, d.kind, d.status, d.status_at, d.randomized, d.site_id, d.site_at, d.first_seen, d.last_seen,
						d.last_confirmed_alive, d.indexed_last_seen, d.claim_broken, d.conflicts, d.merged_into, d.visitor_since, d.joined_at, d.unplaced, d.untold)
					IS DISTINCT FROM (x.version, x.kind, x.status, x.status_at, x.randomized, x.site, x.site_at, x.first_seen, x.last_seen,
						x.last_confirmed_alive, x.indexed_last_seen, x.claim_broken, x.conflicts, x.merged_into, x.visitor_since, x.joined_at, x.unplaced, x.untold))
			SELECT count(*) FROM devices d JOIN x ON d.org_id = $1 AND d.device_id = x.device_id AND d.version = x.was`, t.org, list, ids, bases).Scan(&n); err != nil {
		return fmt.Errorf("inventory: writing devices: %w", err)
	}
	if n != len(changed) {
		return fmt.Errorf("%w: %d of %d devices", ErrConflict, len(changed)-n, len(changed))
	}
	return nil
}

// deviceIDs returns the devices that a set of changes has rows for.
func deviceIDs(ch *identity.Changes) []string {
	return each(ch.Devices, func(d identity.DeviceChange) string { return string(d.Device.ID) })
}

func (t *Tx) writeMACs(ctx context.Context, ch *identity.Changes) error {
	t.newMACs, t.turnedOn = nil, nil
	if len(ch.Devices) == 0 {
		return nil
	}
	rows := []macRow{}
	for _, d := range ch.Devices {
		for _, m := range d.Device.MACs {
			row := macRow{OrgID: string(t.org), MAC: m.MAC, Space: string(m.Space), Device: string(d.Device.ID), Presence: each(m.Presence, fromPresence), ByHand: m.ByHand}
			if t.cfg.Vendor != nil {
				row.Vendor = t.cfg.Vendor(m.MAC)
			}
			rows = append(rows, row)
		}
	}
	ids := deviceIDs(ch)
	// A MAC can move from one of these devices to another, so only those that none of them has
	// any more go.
	if _, err := t.exec(ctx, "the MACs that devices lost", `DELETE FROM device_macs d WHERE d.org_id = $1 AND d.device_id = ANY($3)
		AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::device_macs, $2) x
			WHERE x.mac = d.mac AND x.address_space_id = d.address_space_id)`, rows, ids); err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	// One that's as it was isn't written again. The rows that neither were as they should be nor
	// could be written belong to a device that isn't one of these.
	list, err := json.Marshal(rows)
	if err != nil {
		return fmt.Errorf("inventory: MACs: %w", err)
	}
	var others int
	var addedMACs, addedDevs []string
	if err := t.QueryRow(ctx, `WITH x AS (SELECT mac, address_space_id, device_id, vendor, presence, by_hand FROM jsonb_populate_recordset(NULL::device_macs, $2)),
			put AS (INSERT INTO device_macs AS d (org_id, mac, address_space_id, device_id, vendor, presence, by_hand)
				SELECT $1::text, mac, address_space_id, device_id, vendor, presence, by_hand FROM x
				ON CONFLICT (org_id, mac, address_space_id) DO UPDATE SET device_id = EXCLUDED.device_id, presence = EXCLUDED.presence, by_hand = EXCLUDED.by_hand,
					vendor = CASE WHEN EXCLUDED.vendor <> '' THEN EXCLUDED.vendor ELSE d.vendor END
				WHERE d.device_id = ANY($3) AND (d.device_id <> EXCLUDED.device_id OR d.presence <> EXCLUDED.presence OR d.by_hand <> EXCLUDED.by_hand OR EXCLUDED.vendor NOT IN ('', d.vendor))
				RETURNING mac, address_space_id, device_id, (xmax = 0) AS added)
			SELECT
				(SELECT count(*) FROM x WHERE NOT EXISTS (SELECT 1 FROM put WHERE put.mac = x.mac AND put.address_space_id = x.address_space_id)
					AND NOT EXISTS (SELECT 1 FROM device_macs d WHERE d.org_id = $1 AND d.mac = x.mac AND d.address_space_id = x.address_space_id AND d.device_id = x.device_id)),
				coalesce((SELECT array_agg(mac::text ORDER BY mac, address_space_id, device_id) FROM put WHERE added), '{}'),
				coalesce((SELECT array_agg(device_id ORDER BY mac, address_space_id, device_id) FROM put WHERE added), '{}')`,
		t.org, list, ids).Scan(&others, &addedMACs, &addedDevs); err != nil {
		return fmt.Errorf("inventory: writing MACs: %w", err)
	}
	if others > 0 {
		return fmt.Errorf("%w: %d MACs belong to other devices", ErrConflict, others)
	}
	t.newMACs = addedDevs
	// If a newly owned MAC was earlier bound to a polled device without being in device_macs,
	// record the parting even if the host is now seen at a different IP and outOf never runs.
	if len(addedMACs) > 0 {
		if _, err := t.Exec(ctx, `WITH pairs AS (
				SELECT DISTINCT b.device_id AS gear, x.device_id AS host
				FROM unnest($2::text[]::macaddr[], $3::text[]) AS x (mac, device_id)
				JOIN devices g ON g.org_id = $1 AND g.kind = 'infrastructure' AND g.device_id <> x.device_id
				JOIN LATERAL (
					SELECT device_id FROM bindings b
					WHERE b.org_id = $1 AND b.device_id = g.device_id AND (b.mac = x.mac OR x.mac = ANY(b.earlier_macs))
					UNION
					SELECT device_id FROM binding_history b
					WHERE b.org_id = $1 AND b.device_id = g.device_id AND (b.mac = x.mac OR x.mac = ANY(b.earlier_macs))
				) b ON true
				WHERE NOT (g.device_id = ANY (device_parts($1, x.device_id)))
			)
			SELECT note_parted($1, gear, host) FROM pairs`, t.org, addedMACs, addedDevs); err != nil {
			return fmt.Errorf("inventory: noting MACs parted from network devices: %w", err)
		}
	}
	return nil
}

func (t *Tx) writeNames(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Devices) == 0 {
		return nil
	}
	rows := []nameRow{}
	for _, d := range ch.Devices {
		for _, n := range d.Device.Names {
			rows = append(rows, fromName(string(t.org), d.Device.ID, n))
		}
	}
	// Those that are gone, and those that say something else now, become history. One that went to another device with
	// its MAC address is neither.
	if _, err := t.exec(ctx, "old names", `WITH gone AS (
			DELETE FROM device_names d WHERE d.org_id = $1 AND d.device_id = ANY($3)
				AND NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::device_names, $2) x WHERE x.device_id = d.device_id
					AND x.source = d.source AND x.mac = d.mac AND x.address_space_id = d.address_space_id AND x.name = d.name)
			RETURNING *)
		INSERT INTO device_name_history (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
		SELECT org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen FROM gone d
		WHERE d.mac = '00:00:00:00:00:00' OR NOT EXISTS (SELECT 1 FROM jsonb_populate_recordset(NULL::device_names, $2) x
			WHERE x.source = d.source AND x.mac = d.mac AND x.address_space_id = d.address_space_id AND x.name = d.name)
		ON CONFLICT DO NOTHING`, rows, deviceIDs(ch)); err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	_, err := t.exec(ctx, "names", `INSERT INTO device_names AS d (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen, other_last_seen)
		SELECT $1::text, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen, other_last_seen
		FROM jsonb_populate_recordset(NULL::device_names, $2)
		ON CONFLICT (org_id, device_id, source, mac, address_space_id) DO UPDATE SET reporter = EXCLUDED.reporter,
			first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen, other_last_seen = EXCLUDED.other_last_seen
		WHERE (d.reporter, d.first_seen, d.last_seen, d.other_last_seen) IS DISTINCT FROM (EXCLUDED.reporter, EXCLUDED.first_seen, EXCLUDED.last_seen, EXCLUDED.other_last_seen)`, rows)
	return err
}

// writeAliases redirects merged devices, and moves what users and others said about them.
func (t *Tx) writeAliases(ctx context.Context, ch *identity.Changes) error {
	for _, a := range ch.Aliases {
		for _, sql := range []string{
			`UPDATE device_aliases SET new_device_id = $3 WHERE org_id = $1 AND new_device_id = $2 AND $4::timestamptz IS NOT NULL AND ($5::text IS NULL) = ($6::inet IS NULL)`,
			`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at, address_space_id, ip) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (org_id, old_device_id) DO UPDATE SET new_device_id = EXCLUDED.new_device_id, merged_at = EXCLUDED.merged_at, address_space_id = EXCLUDED.address_space_id, ip = EXCLUDED.ip`,
		} {
			var space *string
			var ip *netip.Addr
			if a.Addr.IP.IsValid() {
				space, ip = (*string)(&a.Addr.Space), &a.Addr.IP
			}
			if _, err := t.Exec(ctx, sql, t.org, a.Old, a.New, a.At, space, ip); err != nil {
				return fmt.Errorf("inventory: writing an alias: %w", err)
			}
		}
		if err := t.ReconcilePictures(ctx, a.New); err != nil {
			return err
		}
		for _, sql := range []string{
			`INSERT INTO device_tags (org_id, device_id, tag, created_at)
				SELECT org_id, $3::text, tag, created_at FROM device_tags WHERE org_id = $1 AND device_id = $2 ON CONFLICT DO NOTHING`,
			`DELETE FROM device_tags WHERE org_id = $1 AND device_id = $2 AND $3::text IS NOT NULL`,
			`UPDATE devices d SET known = d.known OR o.known, notes = concat_ws(E'\n\n', nullif(d.notes, ''), nullif(o.notes, ''))
				FROM devices o WHERE d.org_id = $1 AND d.device_id = $3 AND o.org_id = $1 AND o.device_id = $2 AND (o.known OR o.notes <> '')`,
			// If both had announced the same service, the newer announcement stays.
			`DELETE FROM passive_services s USING passive_services o WHERE s.org_id = $1 AND o.org_id = $1
				AND s.device_id IN ($2, $3) AND o.device_id IN ($2, $3) AND s.device_id <> o.device_id
				AND (s.protocol, s.port, s.transport, s.instance) = (o.protocol, o.port, o.transport, o.instance)
				AND (s.last_seen < o.last_seen OR (s.last_seen = o.last_seen AND s.device_id = $2))`,
			`UPDATE passive_services SET device_id = $3 WHERE org_id = $1 AND device_id = $2`,
		} {
			if _, err := t.Exec(ctx, sql, t.org, a.Old, a.New); err != nil {
				return fmt.Errorf("inventory: moving what belonged to a merged device: %w", err)
			}
		}
	}
	return nil
}

func (t *Tx) writeAddresses(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Addresses) == 0 {
		return nil
	}
	rows := each(ch.Addresses, func(a identity.Address) addressRow { return fromAddress(string(t.org), a) })
	_, err := t.exec(ctx, "addresses", `INSERT INTO addresses (org_id, address_space_id, ip, generation, claim_since, claim_last,
			claim_hold_until, claim_baseline, provisional_device_id, contests, contest_until, waiting_lookups, apart_lookups, applied_lookups)
		SELECT $1::text, address_space_id, ip, generation, claim_since, claim_last,
			claim_hold_until, claim_baseline, provisional_device_id, contests, contest_until, waiting_lookups, apart_lookups, applied_lookups
		FROM jsonb_populate_recordset(NULL::addresses, $2)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET generation = EXCLUDED.generation,
			claim_since = EXCLUDED.claim_since, claim_last = EXCLUDED.claim_last, claim_hold_until = EXCLUDED.claim_hold_until,
			claim_baseline = EXCLUDED.claim_baseline, provisional_device_id = EXCLUDED.provisional_device_id,
			contests = EXCLUDED.contests, contest_until = EXCLUDED.contest_until, waiting_lookups = EXCLUDED.waiting_lookups,
			apart_lookups = EXCLUDED.apart_lookups, applied_lookups = EXCLUDED.applied_lookups`, rows)
	return err
}

func (t *Tx) writeBindings(ctx context.Context, ch *identity.Changes) error {
	var open, closed []bindingRow
	for _, b := range ch.Bindings {
		row := fromBinding(string(t.org), b)
		if b.Open() {
			open = append(open, row)
		} else {
			closed = append(closed, row)
		}
	}
	// An address has one open binding at a time, so the old one closes before the new one opens.
	for _, rows := range [][]bindingRow{closed, open} {
		if len(rows) == 0 {
			continue
		}
		if _, err := t.exec(ctx, "bindings", `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, earlier_macs, device_id,
				generation, generation_at, opened_at, closed_at, close_reason, contested, last_bound, last_observed, last_confirmed_alive,
				source_interval, seen, sources, lookups, relevant_until, blame, visitor_network_id)
			SELECT $1::text, binding_id, address_space_id, ip, mac, earlier_macs, device_id,
				generation, generation_at, opened_at, closed_at, close_reason, contested, last_bound, last_observed, last_confirmed_alive,
				source_interval, seen, sources, lookups, relevant_until, blame, visitor_network_id
			FROM jsonb_populate_recordset(NULL::bindings, $2)
			ON CONFLICT (org_id, binding_id) DO UPDATE SET mac = EXCLUDED.mac, earlier_macs = EXCLUDED.earlier_macs, device_id = EXCLUDED.device_id,
				generation = EXCLUDED.generation, generation_at = EXCLUDED.generation_at, opened_at = EXCLUDED.opened_at,
				closed_at = EXCLUDED.closed_at, close_reason = EXCLUDED.close_reason, contested = EXCLUDED.contested,
				last_bound = EXCLUDED.last_bound, last_observed = EXCLUDED.last_observed, last_confirmed_alive = EXCLUDED.last_confirmed_alive,
				source_interval = EXCLUDED.source_interval, seen = EXCLUDED.seen, sources = EXCLUDED.sources, lookups = EXCLUDED.lookups,
				relevant_until = EXCLUDED.relevant_until, blame = EXCLUDED.blame, visitor_network_id = EXCLUDED.visitor_network_id`, rows); err != nil {
			return err
		}
	}
	return nil
}

// parts are the device $2 of the organization $1 and all that have been merged into it, as an SQL query. Rows about
// what was before a merge have the ID that the device had then.
const parts = `(SELECT $2::text UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)`

// writePartings has everything follow that a part of a device takes along when users split devices, or undo a merge:
// what goes by a MAC address follows whoever has that, and what goes by an address whoever had it then. See
// identity.Parting. The history goes along as well. Only the events stay what they were.
func (t *Tx) writePartings(ctx context.Context, ch *identity.Changes) error {
	const its = `$3 = (SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = x.mac AND m.address_space_id IN ('', x.address_space_id)
		ORDER BY m.address_space_id DESC LIMIT 1)`
	for _, p := range ch.Partings {
		if p.Undone {
			// The ones that had been merged into it before are a part of it again: merged_into never changes.
			if _, err := t.Exec(ctx, `
				WITH RECURSIVE part AS (SELECT $3::text AS id UNION SELECT d.device_id FROM part JOIN devices d ON d.org_id = $1 AND d.merged_into = part.id),
				gone AS (DELETE FROM device_aliases WHERE org_id = $1 AND old_device_id = $3)
				UPDATE device_aliases a SET new_device_id = $3 FROM part WHERE a.org_id = $1 AND a.old_device_id = part.id AND a.new_device_id = $2 AND part.id <> $3`,
				t.org, p.From, p.To); err != nil {
				return fmt.Errorf("inventory: taking back an alias: %w", err)
			}
		}
		if p.Recorded {
			if err := t.joined(ctx, p); err != nil {
				return err
			}
			if err := t.writeWhenSeen(ctx, p); err != nil {
				return err
			}
		}
		// The same can be there twice, from when it was one device and from when it was two.
		const sooner = `o.org_id = $1 AND (o.device_id = $3 OR o.device_id < x.device_id AND o.device_id IN ` + parts + `)`
		where := columnsOf(p.Addrs)
		for _, table := range []string{"bindings", "binding_history"} {
			if p.Recorded {
				break // all of them are written by now
			}
			// If a merge is undone, an address without a MAC that another part of the device had is that one's.
			if _, err := t.Exec(ctx, `UPDATE `+table+` x SET device_id = $3 WHERE x.org_id = $1 AND x.device_id IN `+parts+` AND (
				x.mac IS NULL AND (x.device_id = $2 OR NOT $7) AND (x.closed_at IS NULL OR x.closed_at > $6 OR x.opened_at >= $6)
					AND (x.address_space_id, x.ip) IN (SELECT * FROM unnest($4::text[], $5::inet[]))
				OR `+its+`)`, t.org, p.From, p.To, where.spaces, where.ips, p.Since, p.Undone); err != nil {
				return fmt.Errorf("inventory: moving the addresses that a part of a device had: %w", err)
			}
		}
		for _, sql := range []string{
			// A polled device can list the address, but it isn't its own then.
			`UPDATE addresses x SET router_device_id = NULL FROM bindings b WHERE x.org_id = $1 AND x.router_device_id = $2
				AND (b.org_id, b.address_space_id, b.ip, b.device_id) = ($1, x.address_space_id, x.ip, $3) AND b.closed_at IS NULL
				AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = $2 AND i.address_space_id = x.address_space_id AND i.address = x.ip AND ` + InService("i") + `)`,
			`UPDATE device_name_history x SET device_id = $3 WHERE x.org_id = $1 AND x.device_id IN ` + parts + ` AND ` + its + `
				AND NOT EXISTS (SELECT 1 FROM device_name_history o WHERE ` + sooner + `
					AND (o.source, o.mac, o.address_space_id, o.name, o.last_seen) = (x.source, x.mac, x.address_space_id, x.name, x.last_seen))`,
			`UPDATE passive_services x SET device_id = $3 WHERE ` + WentAlong("x.last_seen"),
		} {
			if _, err := t.Exec(ctx, sql, t.org, p.From, p.To); err != nil {
				return fmt.Errorf("inventory: moving what goes with a part of a device: %w", err)
			}
		}
		// What ended since counts, however long ago it was seen: an eye that was away can have kept it from expiring.
		if _, err := t.Exec(ctx, PastWentAlong("passive_service_history", `NOT EXISTS (SELECT 1 FROM passive_service_history o WHERE `+sooner+`
				AND (o.protocol, o.port, o.transport, o.instance, o.ended_at) = (x.protocol, x.port, x.transport, x.instance, x.ended_at))`), t.org, p.From, p.To, t.changedSince); err != nil {
			return fmt.Errorf("inventory: moving what a part of a device had announced: %w", err)
		}
		if p.Recorded && t.undoing != nil {
			if err := t.putBackAnnounced(ctx, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeParted records device pairs that shared a MAC without a device_macs move.
func (t *Tx) writeParted(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Parted) == 0 {
		return nil
	}
	a, b := make([]string, len(ch.Parted)), make([]string, len(ch.Parted))
	for i, p := range ch.Parted {
		a[i], b[i] = string(p[0]), string(p[1])
	}
	if _, err := t.Exec(ctx, `SELECT note_parted($1, x.a, x.b) FROM unnest($2::text[], $3::text[]) AS x (a, b)`, t.org, a, b); err != nil {
		return fmt.Errorf("inventory: noting parted devices: %w", err)
	}
	return nil
}

// Undecide gives devices back to the rules, once no decision of a user is left about them.
func (t *Tx) Undecide(ctx context.Context, ids ...identity.DeviceID) error {
	if _, err := t.Exec(ctx, `UPDATE device_macs SET by_hand = false WHERE org_id = $1 AND device_id = ANY($2) AND by_hand`, t.org, texts(ids)); err != nil {
		return fmt.Errorf("inventory: giving devices back to the rules: %w", err)
	}
	return nil
}

func (t *Tx) writeAnswers(ctx context.Context, ch *identity.Changes) error {
	convert := func(a identity.Answer) answerRow { return fromAnswer(string(t.org), a) }
	if len(ch.RemoveAnswers) > 0 {
		if _, err := t.exec(ctx, "answers that were placed", `DELETE FROM address_answers a
			USING jsonb_populate_recordset(NULL::address_answers, $2) x
			WHERE a.org_id = $1 AND a.address_space_id = x.address_space_id AND a.ip = x.ip AND a.answered_at = x.answered_at
				AND a.method = x.method AND a.reporter = x.reporter`, each(ch.RemoveAnswers, convert)); err != nil {
			return err
		}
	}
	if len(ch.AddAnswers) == 0 {
		return nil
	}
	_, err := t.exec(ctx, "answers", `INSERT INTO address_answers (org_id, address_space_id, ip, answered_at, method, reporter, site_id,
			source_interval, baseline, hold_until)
		SELECT $1::text, address_space_id, ip, answered_at, method, reporter, site_id, source_interval, baseline, hold_until
		FROM jsonb_populate_recordset(NULL::address_answers, $2) ON CONFLICT DO NOTHING`, each(ch.AddAnswers, convert))
	return err
}

func (t *Tx) writeSightings(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Sightings) > 0 {
		rows := each(ch.Sightings, func(s identity.Sighting) sightingRow { return fromSighting(string(t.org), s) })
		if _, err := t.exec(ctx, "sightings", `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac)
			SELECT $1::text, address_space_id, ip, seen_at, mac FROM jsonb_populate_recordset(NULL::sightings, $2) ON CONFLICT DO NOTHING`, rows); err != nil {
			return err
		}
	}
	if len(ch.Sweeps) == 0 {
		return nil
	}
	rows := each(ch.Sweeps, func(s identity.Sweep) sweepRow { return fromSweep(string(t.org), s) })
	_, err := t.exec(ctx, "sweeps", `INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, skipped, started_at, finished_at)
		SELECT $1::text, snapshot_id, range_id, address_space_id, cidr, skipped, started_at, finished_at
		FROM jsonb_populate_recordset(NULL::arp_sweeps, $2) ON CONFLICT DO NOTHING`, rows)
	return err
}

func (t *Tx) writeDays(ctx context.Context, ch *identity.Changes) error {
	if len(ch.Days) == 0 {
		return nil
	}
	rows := each(ch.Days, func(d identity.DeviceDay) dayRow {
		return dayRow{string(t.org), d.Day.UTC().Format(time.DateOnly), string(d.Device)}
	})
	_, err := t.exec(ctx, "the days on which devices were seen", `INSERT INTO device_days (org_id, day, device_id)
		SELECT $1::text, day, device_id FROM jsonb_populate_recordset(NULL::device_days, $2) ON CONFLICT DO NOTHING`, rows)
	return err
}

var gatewayProtocols = map[identity.GatewayProtocol]eventsv1.VirtualGateway_Protocol{
	identity.VRRPv4: eventsv1.VirtualGateway_PROTOCOL_VRRP4,
	identity.VRRPv6: eventsv1.VirtualGateway_PROTOCOL_VRRP6,
	identity.HSRPv1: eventsv1.VirtualGateway_PROTOCOL_HSRP1,
	identity.HSRPv2: eventsv1.VirtualGateway_PROTOCOL_HSRP2,
	identity.GLBP:   eventsv1.VirtualGateway_PROTOCOL_GLBP,
}

// event converts an event of the engine's into the message that announces it.
func event(e identity.Event) (*eventsv1.Event, error) {
	ev := &eventsv1.Event{OccurredAt: timestamppb.New(e.At), Baseline: e.Baseline, Update: e.Unannounced}
	if e.SignedIn {
		outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN)
	}
	if e.Device != "" { // or it's only about virtual gateways
		ev.DeviceId = proto.String(string(e.Device))
	}
	switch e.Type {
	case identity.EventNew:
		d := &eventsv1.DeviceNew{}
		if !e.VisitorSince.IsZero() {
			d.VisitorSince = timestamppb.New(e.VisitorSince)
		}
		ev.Detail = &eventsv1.Event_DeviceNew{DeviceNew: d}
	case identity.EventReturned:
		ev.Detail = &eventsv1.Event_DeviceReturned{DeviceReturned: &eventsv1.DeviceReturned{LastSeenAt: timestamppb.New(e.LastSeen)}}
	case identity.EventStale:
		ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: timestamppb.New(e.LastSeen), UnwatchedByEyeIds: e.Unwatched}}
	case identity.EventIPChanged:
		d := &eventsv1.DeviceIpChanged{AddressSpaceId: string(e.Space), NewIp: e.IP.AsSlice()}
		if e.OldIP.IsValid() {
			d.OldIp = e.OldIP.AsSlice()
		}
		ev.Detail = &eventsv1.Event_DeviceIpChanged{DeviceIpChanged: d}
	case identity.EventConflict:
		ev.Detail = &eventsv1.Event_DeviceConflict{DeviceConflict: &eventsv1.DeviceConflict{Mac: e.MAC[:], AddressSpaceIds: texts(e.Spaces)}}
	case identity.EventIPConflict:
		d := &eventsv1.DeviceIpConflict{AddressSpaceId: string(e.Space), Ip: e.IP.AsSlice(), Disputed: e.Disputed, PolledDeviceId: string(e.Router)}
		for _, h := range e.Hosts {
			host := &eventsv1.DeviceIpConflict_Host{DeviceId: string(h.Device), Mac: h.MAC[:]}
			if g, ok := identity.ParseVirtualGateway(h.MAC); ok {
				host.Gateway = &eventsv1.VirtualGateway{Protocol: gatewayProtocols[g.Protocol], Group: uint32(g.Group)} //nolint:gosec // at most 12 bits
			}
			d.Hosts = append(d.Hosts, host)
		}
		ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: d}
	case identity.EventHostnameChanged:
		ev.Detail = &eventsv1.Event_DeviceHostnameChanged{DeviceHostnameChanged: &eventsv1.DeviceHostnameChanged{OldHostname: e.OldName, NewHostname: e.NewName}}
	case identity.EventUpdated:
		reason, ok := map[identity.UpdateReason]eventsv1.DeviceUpdated_Reason{
			identity.UpdatePromoted: eventsv1.DeviceUpdated_REASON_PROMOTED,
			identity.UpdateUserEdit: eventsv1.DeviceUpdated_REASON_USER_EDIT,
			identity.UpdateSplit:    eventsv1.DeviceUpdated_REASON_SPLIT,
		}[e.Reason]
		if !ok {
			return nil, errors.New("inventory: no message for updates because of " + string(e.Reason))
		}
		ev.Detail = &eventsv1.Event_DeviceUpdated{DeviceUpdated: &eventsv1.DeviceUpdated{Reason: reason}}
	case identity.EventMerged:
		ev.Detail = &eventsv1.Event_DeviceMerged{DeviceMerged: &eventsv1.DeviceMerged{MergedDeviceId: string(e.Merged)}}
	case identity.EventRetired:
		ev.Detail = &eventsv1.Event_DeviceRetired{DeviceRetired: &eventsv1.DeviceRetired{}}
	default:
		return nil, errors.New("inventory: no message for events of type " + string(e.Type))
	}
	return ev, nil
}
