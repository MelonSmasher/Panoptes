// Package chosen has what people have decided about a single device: whether and how it's scanned, and whether pictures of its screen or its camera are
// taken. A restore can bring back such a decision about a device that the backup doesn't know. Then it waits until ingest finds the device again.
package chosen

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Word is what somebody has said about pictures.
type Word struct {
	Allowed bool      `json:"allowed"`
	By      string    `json:"by"` // a user's ID
	At      time.Time `json:"at"`
}

// Choice is what people have decided about a device. The zero value is what's usual.
type Choice struct {
	// Off: nobody scans it.
	Off bool
	// Every is how often it's scanned. Zero: as often as every other device.
	Every time.Duration
	// Full: at every TCP port at once.
	Full bool
	// VNC and Camera are about pictures of its screen and its camera, or nil if nobody has said anything.
	VNC, Camera *Word
}

// No is what of it keeps somebody away. That's for a device that may be another one than somebody has meant.
func (c Choice) No() Choice {
	no := func(w *Word) *Word {
		if w != nil && w.Allowed {
			return nil
		}
		return w
	}
	return Choice{Off: c.Off, VNC: no(c.VNC), Camera: no(c.Camera)}
}

// And is what counts if both are about the same device: whatever is stricter.
func (c Choice) And(o Choice) Choice {
	word := func(a, b *Word) *Word {
		switch {
		case a != nil && !a.Allowed:
			return a
		case b != nil && !b.Allowed:
			return b
		case a == nil || b == nil: // a yes for one of them is none for both
			return nil
		}
		return a
	}
	return Choice{Off: c.Off || o.Off, Every: max(c.Every, o.Every), Full: c.Full && o.Full, VNC: word(c.VNC, o.VNC), Camera: word(c.Camera, o.Camera)}
}

// kinds are the names that picture_choices has for them.
func (c *Choice) kinds() map[string]**Word {
	return map[string]**Word{"vnc": &c.VNC, "camera": &c.Camera}
}

// Of returns what people have decided about a device itself, without what's a part of it.
func Of(ctx context.Context, tx pgx.Tx, org, device string) (c Choice, err error) {
	var every *time.Duration
	rows, _ := tx.Query(ctx, `SELECT off AND NOT waiting_off, every, profile = 'full' FROM enrichment_settings WHERE org_id = $1 AND device_id = $2`, org, device)
	if _, err := pgx.ForEachRow(rows, []any{&c.Off, &every, &c.Full}, func() error { return nil }); err != nil {
		return c, fmt.Errorf("chosen: reading how device %s is scanned: %w", device, err)
	}
	if every != nil {
		c.Every = *every
	}
	rows, _ = tx.Query(ctx, `SELECT kind, allowed, said_by, said_at FROM picture_choices WHERE org_id = $1 AND device_id = $2 AND waiting_revision IS DISTINCT FROM revision`, org, device)
	var kind string
	var w Word
	if _, err := pgx.ForEachRow(rows, []any{&kind, &w.Allowed, &w.By, &w.At}, func() error {
		if its := c.kinds()[kind]; its != nil {
			said := w
			*its = &said
		}
		return nil
	}); err != nil {
		return c, fmt.Errorf("chosen: reading whether pictures of device %s are taken: %w", device, err)
	}
	return c, nil
}

// Set has exactly this count for a device itself.
func Set(ctx context.Context, tx pgx.Tx, org, device string, c Choice) error {
	fail := func(err error) error { return fmt.Errorf("chosen: deciding about device %s: %w", device, err) }
	if c.Off || c.Every > 0 || c.Full {
		if _, err := tx.Exec(ctx, `INSERT INTO enrichment_settings (org_id, device_id, off, every, profile) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, device_id) DO UPDATE SET off = EXCLUDED.off OR enrichment_settings.waiting_off,
				every = EXCLUDED.every, profile = EXCLUDED.profile, waiting_off = enrichment_settings.waiting_off AND NOT EXCLUDED.off`, org, device, c.Off, orNull(c.Every), profile(c.Full)); err != nil {
			return fail(err)
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM enrichment_settings WHERE org_id = $1 AND device_id = $2 AND NOT waiting_off`, org, device); err != nil {
		return fail(err)
	}
	if c.Every > 0 { // or it's scanned when it would have been without this
		if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule SET due_at = greatest(due_at, finished_at + $3::interval) WHERE org_id = $1 AND device_id = $2 AND finished_at IS NOT NULL AND due_at <> 'infinity'`, org, device, c.Every); err != nil {
			return fail(err)
		}
	}
	for kind, w := range c.kinds() {
		var err error
		if *w == nil {
			_, err = tx.Exec(ctx, `DELETE FROM picture_choices WHERE org_id = $1 AND device_id = $2 AND kind = $3 AND waiting_revision IS DISTINCT FROM revision`, org, device, kind)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at) VALUES ($1, $2, $3, $4, $5, $6)
				ON CONFLICT (org_id, device_id, kind) DO UPDATE SET revision = DEFAULT, allowed = EXCLUDED.allowed, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at,
					waiting_revision = NULL, waiting_prior_by = NULL, waiting_prior_at = NULL
				WHERE picture_choices.waiting_revision IS DISTINCT FROM picture_choices.revision OR NOT EXCLUDED.allowed`, org, device, kind, (*w).Allowed, (*w).By, (*w).At)
		}
		if err != nil {
			return fail(err)
		}
	}
	return nil
}

// Drop clears existing pictures and requests a fresh search projection in the same transaction as a refusal.
type Drop func(device string, denied Choice) error

// Add has the no in it count for a device as well, on top of what people have decided about that one.
func Add(ctx context.Context, tx pgx.Tx, org, device string, c Choice, drop Drop) error {
	return restrict(ctx, tx, org, device, c, false, drop)
}

// restrict is deliberately one-way. A matching address or MAC can carry a prohibition but never a grant.
// Mark a temporary restriction only when this operation supplied it. An existing prohibition belongs to the device itself.
func restrict(ctx context.Context, tx pgx.Tx, org, device string, c Choice, temporary bool, drop Drop) error {
	c = c.No()
	if c.Off {
		if _, err := tx.Exec(ctx, `INSERT INTO enrichment_settings AS e (org_id, device_id, off, waiting_off)
			VALUES ($1, $2, true, $3) ON CONFLICT (org_id, device_id) DO UPDATE SET off = true, waiting_off = EXCLUDED.waiting_off
			WHERE NOT e.off OR (e.waiting_off AND NOT EXCLUDED.waiting_off)`, org, device, temporary); err != nil {
			return fmt.Errorf("chosen: restricting device %s: %w", device, err)
		}
	}
	for kind, w := range c.kinds() {
		if *w == nil {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO picture_choices AS p (org_id, device_id, kind, allowed, said_by, said_at, revision, waiting_revision)
			SELECT $1, $2, $3, false, $4, $5, id, CASE WHEN $6 THEN id END FROM (SELECT gen_random_uuid() AS id) r
			ON CONFLICT (org_id, device_id, kind) DO UPDATE SET allowed = false, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at,
				revision = EXCLUDED.revision, waiting_revision = EXCLUDED.waiting_revision,
				waiting_prior_by = CASE WHEN p.allowed AND $6 THEN p.said_by END,
				waiting_prior_at = CASE WHEN p.allowed AND $6 THEN p.said_at END
			WHERE p.allowed OR (p.waiting_revision = p.revision AND EXCLUDED.waiting_revision IS NULL)`, org, device, kind, (*w).By, (*w).At, temporary); err != nil {
			return fmt.Errorf("chosen: restricting pictures of device %s: %w", device, err)
		}
	}
	if c.Camera != nil || c.VNC != nil {
		return drop(device, c)
	}
	return nil
}

func orNull(every time.Duration) *time.Duration {
	if every <= 0 {
		return nil
	}
	return &every
}

func profile(full bool) string {
	if full {
		return "full"
	}
	return "default"
}

// Place is an address in an address space.
type Place struct {
	Space string `json:"space"`
	IP    string `json:"ip"`
}

// Waiting is a decision about a device that nobody has found yet.
type Waiting struct {
	// Device is what it was called before the restore.
	Device string
	Choice
	// MACs are those that no device has, and Places where it was last.
	MACs   []string
	Places []Place
	// Applied identifies exact device rows already given this refusal.
	Applied []string
}

// Wait notes it down. Without anything to find the device by, there's nothing to wait for.
func Wait(ctx context.Context, tx pgx.Tx, org string, w Waiting, drop Drop) error {
	w.Choice = w.No()
	// A schedule change carries no refusal. It cannot lift an existing
	// one, including one that is still waiting for an absent device.
	if w.Choice == (Choice{}) {
		return nil
	}
	if len(w.MACs) == 0 && len(w.Places) == 0 {
		return Forget(ctx, tx, org, w.Device)
	}
	// A restore can add another refusal while the device at this address
	// is still unidentified. Apply just the new refusals to existing claimants.
	var lent []string
	var previous Choice
	if err := tx.QueryRow(ctx, `SELECT off, vnc, camera, lent FROM waiting_choices WHERE org_id = $1 AND device_id = $2 FOR UPDATE`, org, w.Device).
		Scan(&previous.Off, &previous.VNC, &previous.Camera, &lent); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("chosen: reading what waits for %s: %w", w.Device, err)
	}
	w.Choice = w.Choice.And(previous.No())
	if _, err := tx.Exec(ctx, `INSERT INTO waiting_choices (org_id, device_id, off, every, profile, vnc, camera, macs, places, applied) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::text[]::macaddr[], $9, $10)
		ON CONFLICT (org_id, device_id) DO UPDATE SET off = EXCLUDED.off, every = EXCLUDED.every, profile = EXCLUDED.profile, vnc = EXCLUDED.vnc, camera = EXCLUDED.camera, macs = EXCLUDED.macs, places = EXCLUDED.places, applied = EXCLUDED.applied`,
		org, w.Device, w.Off, orNull(w.Every), profile(w.Full), w.VNC, w.Camera, append([]string{}, w.MACs...), append([]Place{}, w.Places...), append([]string{}, w.Applied...)); err != nil {
		return fmt.Errorf("chosen: having what's decided about device %s wait: %w", w.Device, err)
	}
	added := w.Choice
	previous = previous.No()
	added.Off = added.Off && !previous.Off
	if previous.Camera != nil {
		added.Camera = nil
	}
	if previous.VNC != nil {
		added.VNC = nil
	}
	if added != (Choice{}) {
		for _, id := range lent {
			if err := restrict(ctx, tx, org, id, added, true, drop); err != nil {
				return err
			}
		}
	}
	return nil
}

// Forget removes a resolved decision, including any temporary holds it supplied.
func Forget(ctx context.Context, tx pgx.Tx, org, device string) error {
	var lent []string
	err := tx.QueryRow(ctx, `DELETE FROM waiting_choices WHERE org_id = $1 AND device_id = $2 RETURNING lent`, org, device).Scan(&lent)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("chosen: %w", err)
	}
	return unlend(ctx, tx, org, lent)
}

// ResetScans removes a scan setting without disturbing independent picture
// choices. A device that only borrowed the setting must also be released.
func ResetScans(ctx context.Context, tx pgx.Tx, org, device string) (bool, error) {
	tag, err := tx.Exec(ctx, `DELETE FROM enrichment_settings WHERE org_id = $1 AND device_id = $2 AND NOT waiting_off`, org, device)
	if err != nil {
		return false, err
	}
	var lent []string
	err = tx.QueryRow(ctx, `UPDATE waiting_choices SET off = false WHERE org_id = $1 AND device_id = $2 AND off RETURNING lent`, org, device).Scan(&lent)
	if errors.Is(err, pgx.ErrNoRows) {
		return tag.RowsAffected() > 0, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM waiting_choices WHERE org_id = $1 AND device_id = $2 AND camera IS NULL AND vnc IS NULL`, org, device); err != nil {
		return false, err
	}
	return true, unlend(ctx, tx, org, lent)
}

// unlend takes back what these devices only had for the time being.
func unlend(ctx context.Context, tx pgx.Tx, org string, devices []string) error {
	if len(devices) == 0 {
		return nil
	}
	// More than one device can have used this address. Keep each restriction until its last possible owner is accounted for.
	const scans = ` WHERE e.org_id = $1 AND e.device_id = ANY ($2) AND e.waiting_off AND NOT EXISTS
		(SELECT 1 FROM waiting_choices w WHERE w.org_id = e.org_id AND e.device_id = ANY (w.lent) AND w.off)`
	const pictures = ` WHERE p.org_id = $1 AND p.device_id = ANY ($2) AND p.waiting_revision = p.revision
			AND NOT EXISTS (SELECT 1 FROM waiting_choices w WHERE w.org_id = p.org_id AND p.device_id = ANY (w.lent)
				AND (CASE p.kind WHEN 'camera' THEN w.camera ELSE w.vnc END)->>'allowed' = 'false')`
	for _, sql := range []string{
		`DELETE FROM enrichment_settings e` + scans + ` AND e.every IS NULL AND e.profile = 'default'`,
		`UPDATE enrichment_settings e SET off = false, waiting_off = false` + scans,
		// Recover only this same row's previous decision. A later explicit
		// choice changes revision and a permanent refusal clears the marker.
		`UPDATE picture_choices p SET allowed = true, said_by = p.waiting_prior_by, said_at = p.waiting_prior_at, revision = DEFAULT,
			waiting_revision = NULL, waiting_prior_by = NULL, waiting_prior_at = NULL` + pictures +
			` AND p.waiting_prior_by IS NOT NULL AND p.waiting_prior_at IS NOT NULL`,
		`DELETE FROM picture_choices p` + pictures,
	} {
		if _, err := tx.Exec(ctx, sql, org, devices); err != nil {
			return fmt.Errorf("chosen: %w", err)
		}
	}
	return nil
}

// Known is for devices that had no MAC address until now, and those that turn out to be a part of another one. What they had for the time being is
// taken back: Found gives it to the right one. Call this before what a merged device has goes to the other one. It returns those that somebody has
// turned on in between. That counts.
func Known(ctx context.Context, tx pgx.Tx, org string, devices []string) (turnedOn []string, err error) {
	rows, _ := tx.Query(ctx, `SELECT l.id, w.off AND NOT EXISTS (SELECT 1 FROM enrichment_settings e WHERE e.org_id = $1 AND e.device_id = l.id AND e.off)
		FROM waiting_choices w CROSS JOIN LATERAL unnest(w.lent) l (id) WHERE w.org_id = $1 AND l.id = ANY ($2) ORDER BY 1, 2`, org, devices)
	var id string
	var on bool
	var had []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &on}, func() error {
		had = append(had, id)
		if on {
			turnedOn = append(turnedOn, id)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("chosen: looking for what a device only had for the time being: %w", err)
	}
	if len(had) == 0 {
		return nil, nil
	}
	// If its MAC addresses were found before, it only waited for this.
	if _, err := tx.Exec(ctx, `WITH over AS (DELETE FROM waiting_choices WHERE org_id = $1 AND macs = '{}' AND lent && $2 AND lent <@ $2)
		UPDATE waiting_choices SET lent = ARRAY(SELECT id FROM unnest(lent) id WHERE id <> ALL ($2)) WHERE org_id = $1 AND lent && $2 AND NOT (macs = '{}' AND lent <@ $2)`, org, had); err != nil {
		return nil, fmt.Errorf("chosen: %w", err)
	}
	return turnedOn, unlend(ctx, tx, org, had)
}

// Found applies restrictions for newly associated MAC addresses. turnedOn is what Known has returned.
func Found(ctx context.Context, tx pgx.Tx, org string, devices, turnedOn []string, drop Drop) error {
	rows, _ := tx.Query(ctx, `SELECT m.device_id, w.device_id, w.off, w.vnc, w.camera, array_agg(DISTINCT m.mac::text), w.lent, m.device_id = ANY(w.applied), w.places <> '[]',
			EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = m.device_id AND b.closed_at IS NULL)
		FROM waiting_choices w JOIN device_macs m ON m.org_id = w.org_id AND m.mac = ANY (w.macs) WHERE w.org_id = $1 AND m.device_id = ANY ($2)
		GROUP BY m.device_id, w.org_id, w.device_id ORDER BY 1, 2`, org, devices)
	type found struct {
		Now, Was                      string
		Off                           bool
		VNC, Camera                   *Word
		MACs, Lent                    []string
		Applied, HasPlaces, Somewhere bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[found])
	if err != nil {
		return fmt.Errorf("chosen: looking for what waits for a device: %w", err)
	}
	for _, f := range list {
		c := Choice{Off: f.Off && !slices.Contains(turnedOn, f.Now), VNC: f.VNC, Camera: f.Camera}
		// A MAC may be present long before its first binding. The
		// device already received the refusal then. Its current choices,
		// including any later change, belong to that device alone.
		if !f.Applied {
			if err := Add(ctx, tx, org, f.Now, c, drop); err != nil {
				return err
			}
		}
		if f.HasPlaces && !f.Somewhere {
			// Until the MAC has a binding we cannot rule out its old
			// address, even if nothing there has answered yet.
			if !f.Applied {
				if _, err := tx.Exec(ctx, `UPDATE waiting_choices SET applied=array_append(applied,$3::text) WHERE org_id=$1 AND device_id=$2`, org, f.Was, f.Now); err != nil {
					return fmt.Errorf("chosen: marking a refusal as applied: %w", err)
				}
			}
			continue
		}
		if _, err := tx.Exec(ctx, `WITH one AS (DELETE FROM waiting_choices WHERE org_id = $1 AND device_id = $2 AND macs <@ $3::text[]::macaddr[])
			UPDATE waiting_choices SET macs = ARRAY(SELECT m FROM unnest(macs) m WHERE m <> ALL ($3::text[]::macaddr[]) ORDER BY m), places = '[]', lent = '{}'
			WHERE org_id = $1 AND device_id = $2 AND NOT macs <@ $3::text[]::macaddr[]`, org, f.Was, f.MACs); err != nil {
			return fmt.Errorf("chosen: %w", err)
		}
		if len(f.Lent) > 0 { // by now, everybody knows that it's none of those
			if err := unlend(ctx, tx, org, f.Lent); err != nil {
				return err
			}
		}
	}
	return nil
}

// Seen is for devices without a MAC address: these, or all of them if it's nil. If one is where something waits for a device, it can be that one, so it
// has its no for the time being. If the device never had a MAC address, it's that one.
func Seen(ctx context.Context, tx pgx.Tx, org string, devices []string, drop Drop) error {
	rows, _ := tx.Query(ctx, `SELECT DISTINCT d.device_id, w.device_id, w.off, w.vnc, w.camera, w.macs = '{}'
		FROM waiting_choices w CROSS JOIN LATERAL jsonb_to_recordset(w.places) p (space text, ip inet) JOIN bindings b ON b.org_id = w.org_id AND b.address_space_id = p.space AND b.ip = p.ip AND b.closed_at IS NULL
			JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id AND (d.kind = 'provisional' OR w.macs = '{}') AND d.status NOT IN ('merged', 'retired')
		WHERE w.org_id = $1 AND ($2::text[] IS NULL OR d.device_id = ANY ($2)) AND NOT d.device_id = ANY (w.lent) ORDER BY 1, 2`, org, devices)
	type seen struct {
		Now, Was    string
		Off         bool
		VNC, Camera *Word
		Itself      bool
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[seen])
	if err != nil {
		return fmt.Errorf("chosen: looking for what waits at an address: %w", err)
	}
	for _, s := range list {
		c := Choice{Off: s.Off, VNC: s.VNC, Camera: s.Camera}
		if s.Itself {
			if err := Add(ctx, tx, org, s.Now, c, drop); err != nil {
				return err
			}
			if err := Forget(ctx, tx, org, s.Was); err != nil {
				return err
			}
			continue
		}
		if c.No() == (Choice{}) {
			continue
		}
		if err := restrict(ctx, tx, org, s.Now, c, true, drop); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE waiting_choices SET lent = lent || $3::text WHERE org_id = $1 AND device_id = $2`, org, s.Was, s.Now); err != nil {
			return fmt.Errorf("chosen: %w", err)
		}
	}
	return nil
}
