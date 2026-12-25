package notifier

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

const (
	// listenEvery is how often the notifier takes the heartbeats that have come in.
	listenEvery = 5 * time.Second
	// lively is how long after a heartbeat an eye still counts as running.
	lively = 4 * bus.HeartbeatInterval
	// together is how far apart eyes at a site may go quiet, or come back, to be in one alert.
	together = 2 * time.Minute
	// deaf is how long this notifier may be without NATS, or stand still, before the silence
	// is its own fault. All eyes then get the full time again.
	deaf = 2 * time.Minute
	// holdFor is how long an event waits when it isn't clear yet whether an eye is offline.
	holdFor = 2 * time.Minute
)

// MinEyeOffline is the shortest time after which an eye can count as offline.
const MinEyeOffline = lively

type eyeKey struct{ org, id string }

// ears is what this notifier has heard from the eyes itself. The database only knows what the
// api has heard, and the api may have been down.
type ears struct {
	mu    sync.Mutex
	heard map[eyeKey]time.Time
	// since is when it started to listen, and last when it knew that it still did.
	since, last time.Time
}

func newEars(now time.Time) *ears { return &ears{heard: map[eyeKey]time.Time{}, since: now} }

// hear takes a heartbeat. It only matters who it's from, and the server sees to it that eyes
// use their own subjects.
func (e *ears) hear(subject string, now time.Time) {
	t := strings.Split(subject, ".")
	if len(t) != 3 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.heard[eyeKey{t[1], t[2]}] = now
}

// check has to be called often. It returns false while a silence says nothing about the eyes.
func (e *ears) check(connected bool, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !connected {
		return false
	}
	if gap := now.Sub(e.last); gap > deaf || gap < -deaf {
		e.since = now
		// If the clock was ahead, what was heard then would be the last for as long as that.
		for key, at := range e.heard {
			if at.After(now) {
				e.heard[key] = now
			}
		}
	}
	e.last = now
	return true
}

// listening reports whether something was heard since it began to listen, or the last time that it had to begin anew.
func (e *ears) listening(heard time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return heard.After(e.since)
}

// quiet returns when an eye was last heard, going by stored as well, which can be nil, and
// since when it's been quiet while somebody was listening.
func (e *ears) quiet(key eyeKey, stored *time.Time) (heard, since time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if stored != nil && !e.last.IsZero() && stored.After(e.last.Add(deaf)) {
		// That was written while the server's clock was ahead. Until the eye is heard again, it counts from
		// now on, or else it would never be quiet.
		if e.heard[key].IsZero() {
			e.heard[key] = e.last
		}
		stored = nil
	}
	heard = e.heard[key]
	if stored != nil && stored.After(heard) {
		heard = *stored
	}
	if since = heard; e.since.After(since) {
		since = e.since
	}
	return heard, since
}

// forget drops the eyes that aren't among the known ones.
func (e *ears) forget(known map[eyeKey]bool, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for key, at := range e.heard {
		if !known[key] && now.Sub(at) > lively { // a new one may not be known yet
			delete(e.heard, key)
		}
	}
}

// watchEyes listens for heartbeats, and has people told when they stop.
func (n *Notifier) watchEyes(ctx context.Context) {
	var hearing atomic.Bool
	var listening sync.WaitGroup
	defer listening.Wait()
	listening.Go(func() {
		bus.Listen(ctx, n.nc, permissions.Notifier, listenEvery, n.log, func(h bus.Heard) { n.ears.hear(h.Subject, n.cfg.Now()) }, hearing.Store)
	})
	for ctx.Err() == nil {
		if err := n.checkEyes(ctx, hearing.Load() && n.connected(ctx)); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't check on the eyes", "error", err)
		}
		pause(ctx, n.cfg.Tick)
	}
}

// connected reports whether the NATS server answers.
func (n *Notifier) connected(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return n.nc.IsConnected() && n.nc.FlushWithContext(ctx) == nil
}

// eye is one that's allowed to send, and how it's doing.
type eye struct {
	OrgID, SiteID, ID, Name string

	EnrolledAt time.Time
	StoredAt   *time.Time // the last heartbeat that the api got
	DeclaredAt *time.Time // since when it counts as offline. Nil: it doesn't.
	OfflineAt  *time.Time // its last heartbeat before that

	heard, quietSince time.Time
}

func (e *eye) proto(heard time.Time) *eventsv1.SilentEye {
	return &eventsv1.SilentEye{EyeId: e.ID, Name: e.Name, LastHeardAt: timestamppb.New(heard)}
}

// checkEyes logs which eyes have gone offline or come back.
func (n *Notifier) checkEyes(ctx context.Context, connected bool) error {
	now := n.cfg.Now()
	if !n.ears.check(connected, now) {
		return nil
	}
	// Whoever shut an eye out knows that it's gone.
	if _, err := n.pool.Exec(ctx, `
		UPDATE eye_outages o SET ended_at = greatest($1, declared_at) WHERE ended_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = o.org_id AND k.eye_id = o.eye_id AND k.revoked_at IS NULL)`, now); err != nil {
		return fmt.Errorf("notifier: closing the outages of eyes: %w", err)
	}
	rows, err := n.pool.Query(ctx, `
		SELECT e.org_id, e.site_id, e.eye_id, e.name, k.enrolled_at, h.received_at, o.declared_at, o.last_heard_at
		FROM eyes e
		JOIN eye_keys k ON k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL
		LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
		LEFT JOIN eye_outages o ON o.org_id = e.org_id AND o.eye_id = e.eye_id AND o.ended_at IS NULL
		ORDER BY lower(e.name), e.eye_id`)
	if err != nil {
		return fmt.Errorf("notifier: looking up the eyes: %w", err)
	}
	known, sites := map[eyeKey]bool{}, map[eyeKey][]*eye{}
	var e eye
	if _, err := pgx.ForEachRow(rows, []any{&e.OrgID, &e.SiteID, &e.ID, &e.Name, &e.EnrolledAt, &e.StoredAt, &e.DeclaredAt, &e.OfflineAt}, func() error {
		one := e
		key, site := eyeKey{e.OrgID, e.ID}, eyeKey{e.OrgID, e.SiteID}
		one.heard, one.quietSince = n.ears.quiet(key, e.StoredAt)
		known[key], sites[site] = true, append(sites[site], &one)
		return nil
	}); err != nil {
		return fmt.Errorf("notifier: looking up the eyes: %w", err)
	}
	n.ears.forget(known, now)
	returned := map[eyeKey]time.Time{}
	var problems []error
	for _, eyes := range sites {
		problems = append(problems, n.gone(ctx, now, eyes), n.back(ctx, now, eyes, returned))
	}
	n.returned = returned
	return errors.Join(problems...)
}

// gone logs which eyes of a site have been quiet for too long. If there are others that went
// quiet at about the same time, it waits for them.
func (n *Notifier) gone(ctx context.Context, now time.Time, eyes []*eye) error {
	var silent, running []*eye
	first := now
	for _, e := range eyes {
		switch {
		// Known, or not started yet. If it enrolled while the clock was ahead, whatever was heard from it was after that.
		case e.DeclaredAt != nil || e.heard.IsZero() || e.heard.Before(e.EnrolledAt) && !e.EnrolledAt.After(now):
		case now.Sub(e.quietSince) < n.cfg.EyeOffline:
			running = append(running, e)
		default:
			silent = append(silent, e)
			if e.quietSince.Before(first) {
				first = e.quietSince
			}
		}
	}
	if len(silent) == 0 {
		return nil
	}
	for _, e := range running {
		if !e.quietSince.After(first.Add(together)) {
			return nil
		}
	}
	off := &eventsv1.EyeOffline{SiteId: silent[0].SiteID, WholeSite: len(running) == 0}
	ids, heard := []string{}, []time.Time{}
	for _, e := range silent {
		off.Eyes = append(off.Eyes, e.proto(e.heard))
		ids, heard = append(ids, e.ID), append(heard, e.heard)
	}
	return n.logEyes(ctx, now, silent[0].OrgID, &eventsv1.Event{Detail: &eventsv1.Event_EyeOffline{EyeOffline: off}}, ids, `
		INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at)
		SELECT $1::text, id, heard, $3::timestamptz FROM unnest($2::text[], $4::timestamptz[]) v (id, heard) ON CONFLICT DO NOTHING`, heard)
}

// back logs which eyes of a site are running again. If others are still offline, it gives them
// a moment to come back too. returned gets when each one was first noticed.
func (n *Notifier) back(ctx context.Context, now time.Time, eyes []*eye, returned map[eyeKey]time.Time) error {
	var up []*eye
	on := &eventsv1.EyeOnline{SiteId: eyes[0].SiteID}
	first := now
	for _, e := range eyes {
		switch key := (eyeKey{e.OrgID, e.ID}); {
		case e.DeclaredAt == nil:
		// One that went offline while the clock was ahead is back once it's really heard: see ears.check.
		case !e.heard.After(*e.DeclaredAt) && (!e.DeclaredAt.After(now) || !n.ears.listening(e.heard)) || now.Sub(e.heard) >= lively:
			on.StillOfflineEyeIds = append(on.StillOfflineEyeIds, e.ID)
		default:
			at, ok := n.returned[key]
			if !ok || at.After(now) {
				at = now
			}
			if returned[key] = at; at.Before(first) {
				first = at
			}
			up = append(up, e)
			since := *e.OfflineAt
			if since.After(now) {
				since = now
			}
			on.Eyes = append(on.Eyes, e.proto(since))
		}
	}
	if len(up) == 0 || len(on.GetStillOfflineEyeIds()) > 0 && now.Sub(first) < together {
		return nil
	}
	ids := []string{}
	for _, e := range up {
		ids = append(ids, e.ID)
	}
	// An outage from the future has no times that are right, so nothing is kept of it.
	return n.logEyes(ctx, now, up[0].OrgID, &eventsv1.Event{Detail: &eventsv1.Event_EyeOnline{EyeOnline: on}}, ids, `
		WITH wrong AS (DELETE FROM eye_outages WHERE org_id = $1 AND eye_id = ANY ($2) AND ended_at IS NULL AND declared_at > $3 RETURNING 1),
			ended AS (UPDATE eye_outages SET ended_at = $3 WHERE org_id = $1 AND eye_id = ANY ($2) AND ended_at IS NULL AND declared_at <= $3 RETURNING 1)
		SELECT 1 FROM wrong UNION ALL SELECT 1 FROM ended`)
}

// errElsewhere means that another notifier was quicker.
var errElsewhere = errors.New("another notifier has done it")

// logEyes changes the outages of eyes, and adds an event about it to the log. If that doesn't
// concern all of them any more, it does neither. The next look will tell what's left to do.
func (n *Notifier) logEyes(ctx context.Context, now time.Time, orgID string, ev *eventsv1.Event, ids []string, sql string, args ...any) error {
	ev.OrgId, ev.OccurredAt = orgID, timestamppb.New(now)
	err := pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, sql, append([]any{orgID, ids, now}, args...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != int64(len(ids)) {
			return errElsewhere
		}
		return logEvent(ctx, tx, ev)
	})
	if err != nil && !errors.Is(err, errElsewhere) {
		return fmt.Errorf("notifier: logging that eyes went offline or came back: %w", err)
	}
	return nil
}

// errHeld means that an event has to wait until it's clear whether an eye is offline.
var errHeld = errors.New("it isn't clear yet whether an eye is offline")

// unseen reports whether a device can only seem to be gone, because every eye that would see it
// is offline. sites are where those are. The error is errHeld if they're quiet, but not for long
// enough to tell.
//
// The eyes are the ones that its last address is known from. If there are none, because a switch
// reported it for example, they're all of its site's.
func (n *Notifier) unseen(ctx context.Context, q db.Querier, orgID string, what *alert.Event) (sites []alert.Ref, err error) {
	if what.Device == nil {
		return nil, nil
	}
	site := ""
	if what.Site != nil {
		site = what.Site.ID
	}
	rows, err := q.Query(ctx, `
		WITH reporters AS (
			SELECT DISTINCT s ->> 'reporter' AS eye_id
			FROM (SELECT sources FROM bindings WHERE org_id = $1 AND device_id = $2 ORDER BY last_observed DESC LIMIT 1) b, jsonb_array_elements(b.sources) s
		), its AS (
			SELECT e.eye_id, e.site_id, h.received_at, o.eye_id IS NOT NULL AS offline, r.eye_id IS NOT NULL AS reported
			FROM eyes e
			JOIN eye_keys k ON k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL
			LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
			LEFT JOIN eye_outages o ON o.org_id = e.org_id AND o.eye_id = e.eye_id AND o.ended_at IS NULL
			LEFT JOIN reporters r ON r.eye_id = e.eye_id
			WHERE e.org_id = $1 AND (r.eye_id IS NOT NULL OR e.site_id = $3)
		)
		SELECT eye_id, site_id, received_at, offline FROM its WHERE reported OR NOT EXISTS (SELECT 1 FROM its WHERE reported)`,
		orgID, what.Device.ID, site)
	if err != nil {
		return nil, fmt.Errorf("notifier: looking up a device's eyes: %w", err)
	}
	now := n.cfg.Now()
	var id, siteID string
	var stored *time.Time
	var offline, running, held bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &siteID, &stored, &offline}, func() error {
		heard, since := n.ears.quiet(eyeKey{orgID, id}, stored)
		switch {
		case offline:
			sites = append(sites, alert.Ref{ID: siteID})
		case now.Sub(heard) < lively, now.Sub(since) > n.cfg.EyeOffline+2*together:
			// It's there, or it should have been declared offline long ago and wasn't.
			running = true
		default:
			held = true
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("notifier: looking up a device's eyes: %w", err)
	}
	switch {
	case running:
		return nil, nil
	case held:
		return nil, errHeld
	}
	return sites, nil
}

// aboutEyes describes eyes that went offline or came back.
func (n *Notifier) aboutEyes(ctx context.Context, q db.Querier, ev *eventsv1.Event, what *alert.Event) error {
	off, on := ev.GetEyeOffline(), ev.GetEyeOnline()
	siteID, eyes, state, since := off.GetSiteId(), off.GetEyes(), "offline", ", last heard "
	if on != nil {
		siteID, eyes, state, since = on.GetSiteId(), on.GetEyes(), "online", ", offline since "
	}
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, ev.GetOrgId(), siteID)
	if err != nil {
		return err
	}
	what.Site = &site
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(v...)})
	}

	first := ev.GetOccurredAt().AsTime()
	list := []map[string]any{}
	for i, e := range eyes {
		at := e.GetLastHeardAt().AsTime().UTC()
		if at.Before(first) {
			first = at
		}
		list = append(list, map[string]any{"id": e.GetEyeId(), "name": e.GetName(), "last_heard_at": at})
		if i < maxHosts {
			fact("Eye", alert.From(e.GetName()), since+at.Format("2006-01-02 15:04 MST"))
		}
	}
	if more := len(eyes) - maxHosts; more > 0 {
		fact("Eyes", fmt.Sprintf("and %d more", more))
	}
	what.Details["state"], what.Details["eyes"] = state, list

	switch {
	case len(eyes) == 1 && on == nil:
		what.Title = alert.Say("Eye offline: ", alert.From(eyes[0].GetName()))
	case len(eyes) == 1:
		what.Title = alert.Say("Eye back online: ", alert.From(eyes[0].GetName()))
	case on == nil:
		what.Title = alert.Say(fmt.Sprintf("%d eyes offline at ", len(eyes)), alert.From(site.Name))
	default:
		what.Title = alert.Say(fmt.Sprintf("%d eyes back online at ", len(eyes)), alert.From(site.Name))
	}
	if on == nil {
		if what.Details["whole_site"] = off.GetWholeSite(); off.GetWholeSite() {
			fact("Other eyes there", "none is running")
		}
	} else {
		still := []alert.Ref{}
		for i, id := range on.GetStillOfflineEyeIds() {
			e, err := named(ctx, q, `SELECT name FROM eyes WHERE org_id = $1 AND eye_id = $2`, ev.GetOrgId(), id)
			if err != nil {
				return err
			}
			if still = append(still, e); i < maxHosts {
				fact("Still offline", alert.From(e.Name))
			}
		}
		what.Details["still_offline"] = still
	}

	// These weren't necessarily alerted for one by one: see unseen.
	var devices int
	if err := q.QueryRow(ctx, `
		SELECT count(DISTINCT ev.device_id) FROM events ev JOIN devices d USING (org_id, device_id)
		WHERE ev.org_id = $1 AND ev.type = 'device.stale' AND ev.occurred_at > $2 AND ev.occurred_at <= $3 AND NOT ev.baseline AND d.site_id = $4`,
		ev.GetOrgId(), first, ev.GetOccurredAt().AsTime(), siteID).Scan(&devices); err != nil {
		return fmt.Errorf("notifier: counting the devices that went quiet: %w", err)
	}
	if what.Details["devices_gone"] = devices; devices > 0 {
		fact("Devices gone meanwhile", fmt.Sprint(devices))
	}

	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/eyes"
		if len(eyes) == 1 {
			what.URL += "/" + eyes[0].GetEyeId()
		}
	}
	return nil
}
