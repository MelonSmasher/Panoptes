package results

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Parted has what's known at a device's addresses go with it, after a user split it off from another one, or
// undid a merge. It's to be called once the inventory is written. Without it, every service would end there and
// be found again.
//
// If a merge is undone, rec is its record, and each device is looked at in the way that it was before. Nothing is scanned
// that somebody had said to leave alone, before the merge or since. Without a record, the device is looked at in the
// way that the other one was, unless there's a choice for it from before.
func Parted(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID, rec *inventory.Record) error {
	if err := partBlocks(ctx, tx, org, from, to, tx.MergedAt()); err != nil { // before anything of the schedule
		return err
	}
	if _, err := tx.Exec(ctx, inventory.OpenPorts(), org, from, to); err != nil {
		return fmt.Errorf("results: moving services to device %s: %w", to, err)
	}
	if _, err := tx.Exec(ctx, inventory.Sites(), org, from, to); err != nil {
		return fmt.Errorf("results: moving the sites of web servers to device %s: %w", to, err)
	}
	if _, err := tx.Exec(ctx, inventory.PastWentAlong("active_service_history", "true"), org, from, to, tx.ChangedSince()); err != nil {
		return fmt.Errorf("results: moving the history of services to device %s: %w", to, err)
	}
	if err := partPictures(ctx, tx, org, from, to, rec == nil); err != nil {
		return err
	}
	if err := partQuestions(ctx, tx, org, from, to); err != nil {
		return err
	}
	if err := partOwnPorts(ctx, tx, org, from, to, rec == nil); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE web_pages x SET device_id=$3 WHERE `+inventory.WentAlong("x.last_seen"), org, from, to); err != nil {
		return fmt.Errorf("results: moving web pages to device %s: %w", to, err)
	}
	// Each keeps why a port of its own still counts as open, and since when that has been in doubt. Without that, the week that a busy port
	// has would begin anew, and nobody would know why it's there.
	if _, err := tx.Exec(ctx, `UPDATE doubted_closings x SET device_id=$3 WHERE `+inventory.WentAlong("x.at"), org, from, to); err != nil {
		return fmt.Errorf("results: moving ports that are in doubt to device %s: %w", to, err)
	}
	if err := partLastServices(ctx, tx, org, from, to); err != nil {
		return err
	}
	if rec != nil {
		return putBackSettings(ctx, tx, org, to, rec)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO enrichment_settings (org_id, device_id, off, every, profile) SELECT org_id, $3, off, every, profile FROM enrichment_choices WHERE org_id = $1 AND device_id = $2
		ON CONFLICT DO NOTHING`, org, from, to); err != nil {
		return fmt.Errorf("results: copying the settings of device %s: %w", from, err)
	}
	return nil
}

// putBackSettings gives each of two devices the settings back that it had before they were merged. If somebody has turned
// scanning off since, that was about both, and Configure has written it down for each. What they've changed otherwise stays
// with the one that they've changed it for.
func putBackSettings(ctx context.Context, tx *inventory.Tx, org identity.OrgID, to identity.DeviceID, rec *inventory.Record) error {
	scans, err := json.Marshal(append([]json.RawMessage{}, rec.Scans...))
	if err != nil {
		return fmt.Errorf("results: %w", err)
	}
	goes := make([]string, len(rec.Goes))
	for i, id := range rec.Goes {
		goes[i] = string(id)
	}
	if _, err := tx.Exec(ctx, `
		WITH was AS MATERIALIZED (SELECT r.device_id, r.off, r.every, r.profile, r.device_id = ANY ($2) AS goes FROM jsonb_array_elements($3::jsonb) j CROSS JOIN LATERAL jsonb_populate_record(NULL::enrichment_settings, j) r)
		INSERT INTO enrichment_settings AS e (org_id, device_id, off, every, profile)
			SELECT $1::text, w.device_id, w.off, w.every, w.profile FROM was w JOIN devices d ON d.org_id = $1 AND d.device_id = w.device_id WHERE w.goes OR w.off
			ON CONFLICT (org_id, device_id) DO UPDATE SET off = EXCLUDED.off OR e.off, every = CASE WHEN e.device_id = ANY ($2) THEN EXCLUDED.every ELSE e.every END,
				profile = CASE WHEN e.device_id = ANY ($2) THEN EXCLUDED.profile ELSE e.profile END`, org, goes, scans); err != nil {
		return fmt.Errorf("results: putting back the settings of device %s: %w", to, err)
	}
	return nil
}

// partBlocks has both devices know what's held against scanning all of their ports. Nobody can tell which of them it was that hung, and neither may
// be asked again because of that.
//
// After a split, the new one has the worst of all parts of the other one. The harm that's in that count doesn't count once more when it goes along
// with its address: see takeHarmAlong. If a merge is undone, each has the lines that it had before that. What has come up since is written down
// for the one that stayed, so the other one gets it as well.
//
// since is when they were merged, also if there's no record of that, and zero if somebody has split them.
func partBlocks(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID, since time.Time) error {
	sql, args := `
		INSERT INTO device_block_state (org_id, device_id, address_space_id, harm_count, quarter_pace, last_harm_at, harm_unanswered, paused_until, last_stopped_at, unanswered, last_block_at,
				blocked_off, blocked_reason, off_at, off_sleeps, sleeps, asleep, awake_harm, own_tries, takes_everything_at, told_off, off_seen_at, told_network, told_harm_at, forgiven_until)
			SELECT $1::text, $3::text, s.address_space_id, sum(s.harm_count), bool_or(s.quarter_pace), max(s.last_harm_at), bool_or(s.harm_unanswered), max(s.paused_until), max(s.last_stopped_at), bool_or(s.unanswered), max(s.last_block_at),
				bool_or(s.blocked_off), coalesce((array_agg(s.blocked_reason ORDER BY s.blocked_reason IN ('machine', 'printer') DESC, s.blocked_reason) FILTER (WHERE s.blocked_off))[1], ''),
				max(s.off_at), max(s.off_sleeps), max(s.sleeps), bool_or(s.asleep), bool_or(s.awake_harm), max(s.own_tries), max(s.takes_everything_at),
				bool_or(s.told_off), max(s.off_seen_at), (array_agg(s.told_network) FILTER (WHERE s.told_network IS NOT NULL))[1], max(s.told_harm_at),
				greatest(max(s.forgiven_until), (SELECT max(h.occurred_at) FROM block_harm_events h WHERE h.org_id = $1 AND h.address_space_id = s.address_space_id AND `+partOf("h.device_id", "$2")+`))
			FROM device_block_state s WHERE s.org_id = $1 AND `+partOf("s.device_id", "$2")+` GROUP BY s.address_space_id
			ON CONFLICT DO NOTHING`, []any{org, from, to}
	if !since.IsZero() {
		sql, args = `
			INSERT INTO device_block_state AS o (org_id, device_id, address_space_id, quarter_pace, paused_until, last_stopped_at, unanswered, blocked_off, blocked_reason, off_at, takes_everything_at, told_off)
			SELECT $1::text, $3::text, s.address_space_id, coalesce(bool_or(s.quarter_pace) FILTER (WHERE s.last_harm_at > $4), false), max(s.paused_until) FILTER (WHERE s.last_stopped_at > $4),
				max(s.last_stopped_at) FILTER (WHERE s.last_stopped_at > $4), coalesce(bool_or(s.unanswered) FILTER (WHERE s.last_stopped_at > $4), false),
				coalesce(bool_or(s.blocked_off) FILTER (WHERE `+offByScans+`), false), CASE WHEN bool_or(s.blocked_off) FILTER (WHERE `+offByScans+`) THEN 'stopped_answering' ELSE '' END,
				max(s.off_at) FILTER (WHERE `+offByScans+`), max(s.takes_everything_at) FILTER (WHERE s.takes_everything_at > $4), coalesce(bool_or(s.told_off) FILTER (WHERE `+offByScans+`), false)
			FROM device_block_state s WHERE s.org_id = $1 AND `+partOf("s.device_id", "$2")+` AND (s.last_stopped_at > $4 OR s.takes_everything_at > $4 OR `+offByScans+`) GROUP BY s.address_space_id
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET quarter_pace = o.quarter_pace OR EXCLUDED.quarter_pace, paused_until = greatest(o.paused_until, EXCLUDED.paused_until),
				last_stopped_at = greatest(o.last_stopped_at, EXCLUDED.last_stopped_at), unanswered = o.unanswered OR EXCLUDED.unanswered, takes_everything_at = greatest(o.takes_everything_at, EXCLUDED.takes_everything_at),
				blocked_off = o.blocked_off OR EXCLUDED.blocked_off, blocked_reason = CASE WHEN o.blocked_off THEN o.blocked_reason ELSE EXCLUDED.blocked_reason END,
				off_at = CASE WHEN o.blocked_off THEN o.off_at ELSE EXCLUDED.off_at END, told_off = CASE WHEN o.blocked_off THEN o.told_off ELSE EXCLUDED.told_off END`, []any{org, from, to, since}
	}
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		return fmt.Errorf("results: copying what's held against device %s: %w", from, err)
	}
	return nil
}

// offByScans is an SQL condition: that the line s was switched off after $4 because of the usual scans. Harm goes by the address where it was.
const offByScans = `s.blocked_off AND s.blocked_reason = 'stopped_answering' AND s.off_at > $4`

// partQuestions has both devices know what they were asked while they were one, and that somebody wanted a login. Nobody can
// tell which of them that was, and neither may be asked again because of that.
func partQuestions(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID) error {
	for _, q := range []string{
		`INSERT INTO questions_asked AS o (org_id, device_id, question, asked_at, login_at, wrong_ports)
			SELECT DISTINCT ON (question) org_id, $3, question, asked_at, min(login_at) OVER (PARTITION BY question), wrong_ports FROM questions_asked
			WHERE org_id = $1 AND ` + isDevice("device_id", "$2") + ` ORDER BY question, asked_at DESC, device_id
			ON CONFLICT (org_id, device_id, question) DO UPDATE SET asked_at = greatest(o.asked_at, EXCLUDED.asked_at), login_at = coalesce(o.login_at, EXCLUDED.login_at)`,
		`INSERT INTO port_questions AS o (org_id, device_id, port, question, asked_at)
			SELECT org_id, $3, port, question, max(asked_at) FROM port_questions WHERE org_id = $1 AND ` + isDevice("device_id", "$2") + ` GROUP BY org_id, port, question ORDER BY port, question
			ON CONFLICT (org_id, device_id, port, question) DO UPDATE SET asked_at = greatest(o.asked_at, EXCLUDED.asked_at)`,
	} {
		if _, err := tx.Exec(ctx, q, org, from, to); err != nil {
			return fmt.Errorf("results: copying what device %s was asked: %w", from, err)
		}
	}
	return nil
}

// partOwnPorts has what people said about ports go along with them. Without it, the next scan could take a port of the new
// device for one that something else answers in its place. If neither has the port now, nobody can tell whose it was, and
// both know it. After an undone merge, each device still has what was said about it before, so only what came since is copied.
func partOwnPorts(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID, split bool) error {
	has := func(device string) string {
		return `(EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND ` + isDevice("s.device_id", device) + ` AND s.transport = o.transport AND s.port = o.port)
			OR EXISTS (SELECT 1 FROM active_service_history s WHERE s.org_id = $1 AND ` + isDevice("s.device_id", device) + ` AND s.transport = o.transport AND s.port = o.port))`
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO own_ports (org_id, device_id, transport, port, said_by, said_at)
			SELECT DISTINCT ON (o.transport, o.port) o.org_id, $3, o.transport, o.port, o.said_by, o.said_at FROM own_ports o
			WHERE o.org_id = $1 AND `+isDevice("o.device_id", "$2")+` AND ($4 OR o.said_at >= $5) AND (`+has("$3")+` OR NOT `+has("$2")+`)
			ORDER BY o.transport, o.port, o.said_at DESC, o.device_id
			ON CONFLICT DO NOTHING`, org, from, to, split, tx.ChangedSince()); err != nil {
		return fmt.Errorf("results: copying whose ports are its own to device %s: %w", to, err)
	}
	return nil
}

// A new device inherits the decision. An undo already has decisions for its parts.
// Copy rather than discard a block when both devices still have that port.
func partPictures(ctx context.Context, tx *inventory.Tx, org identity.OrgID, from, to identity.DeviceID, split bool) error {
	if split {
		if _, err := tx.Exec(ctx, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at)
			SELECT DISTINCT ON (kind) org_id, $3, kind, allowed, said_by, said_at FROM picture_choices c
			WHERE org_id = $1 AND `+isDevice("device_id", "$2")+`
			AND (NOT allowed OR NOT EXISTS (
				SELECT FROM unnest(device_parts($1, $2)) AS p(id)
				WHERE NOT EXISTS (SELECT FROM picture_choices a WHERE a.org_id = $1 AND a.device_id = p.id AND a.kind = c.kind AND a.allowed)))
			ORDER BY kind, allowed, said_at DESC, device_id
			ON CONFLICT DO NOTHING`, org, from, to); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`INSERT INTO screen_looks AS o
			SELECT DISTINCT ON (l.address_space_id, l.port) l.org_id, $3, l.address_space_id, l.port, l.ip, l.outcome, l.viewed, l.reason, l.width, l.height, l.looked_at, l.job_id, l.still_there
			FROM screen_looks l WHERE l.org_id = $1 AND ` + isDevice("l.device_id", "$2") + `
			AND (EXISTS (SELECT FROM bindings b WHERE b.org_id = $1 AND b.device_id = $3 AND b.address_space_id = l.address_space_id AND b.ip = l.ip)
				OR EXISTS (SELECT FROM binding_history b WHERE b.org_id = $1 AND b.device_id = $3 AND b.address_space_id = l.address_space_id AND b.ip = l.ip)
				OR EXISTS (SELECT FROM active_services s WHERE s.org_id = $1 AND s.device_id = $3 AND s.address_space_id = l.address_space_id AND s.port = l.port AND s.ip = l.ip AND s.protocol = 'vnc'))
			ORDER BY l.address_space_id, l.port, l.still_there ASC NULLS LAST, l.looked_at DESC
			ON CONFLICT (org_id, device_id, address_space_id, port) DO UPDATE SET ip = EXCLUDED.ip, outcome = EXCLUDED.outcome,
				viewed = EXCLUDED.viewed, reason = EXCLUDED.reason, width = EXCLUDED.width, height = EXCLUDED.height,
				looked_at = EXCLUDED.looked_at, job_id = EXCLUDED.job_id, still_there = EXCLUDED.still_there
			WHERE o.still_there IS DISTINCT FROM false AND (EXCLUDED.still_there = false OR o.looked_at < EXCLUDED.looked_at)`,
		`INSERT INTO camera_looks AS o
			SELECT DISTINCT ON (l.address_space_id, l.port) l.org_id, $3, l.address_space_id, l.port, l.outcome, l.codec, l.looked_at
			FROM camera_looks l WHERE l.org_id = $1 AND ` + isDevice("l.device_id", "$2") + `
			AND (EXISTS (SELECT FROM active_services s WHERE s.org_id = $1 AND s.device_id = $3 AND s.address_space_id = l.address_space_id AND s.port = l.port AND s.protocol = 'rtsp')
				OR EXISTS (SELECT FROM active_service_history s WHERE s.org_id = $1 AND s.device_id = $3 AND s.address_space_id = l.address_space_id AND s.port = l.port AND s.protocol = 'rtsp'))
			ORDER BY l.address_space_id, l.port, (l.outcome = 'login') DESC, l.looked_at DESC
			ON CONFLICT (org_id, device_id, address_space_id, port) DO UPDATE SET outcome = EXCLUDED.outcome, codec = EXCLUDED.codec, looked_at = EXCLUDED.looked_at
			WHERE o.outcome <> 'login' AND (EXCLUDED.outcome = 'login' OR o.looked_at < EXCLUDED.looked_at)`,
	} {
		if _, err := tx.Exec(ctx, q, org, from, to); err != nil {
			return err
		}
	}
	if err := tx.ReconcilePictures(ctx, from); err != nil {
		return err
	}
	return tx.ReconcilePictures(ctx, to)
}
