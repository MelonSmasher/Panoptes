package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// maxListed is how many events a digest lists. It counts the others.
const maxListed = 100

// addToDigest has an event wait for a channel's next digest.
func (n *Notifier) addToDigest(ctx context.Context, q db.Querier, orgID, channelID, reason string, what *alert.Event) error {
	raw, err := json.Marshal(what)
	if err != nil {
		return fmt.Errorf("notifier: writing an event: %w", err)
	}
	var site *string
	if what.Site != nil {
		site = &what.Site.ID
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO alert_digest_items (org_id, channel_id, event_id, reason, trigger, site_id, occurred_at, added_at, content)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT DO NOTHING`,
		orgID, channelID, what.ID, reason, what.Trigger, site, what.OccurredAt, n.cfg.Now(), raw); err != nil {
		return fmt.Errorf("notifier: adding to a digest: %w", err)
	}
	return nil
}

// pile is what's waiting for one digest.
type pile struct {
	OrgID, ChannelID, Reason string
	First, Last              time.Time // when they were added
}

// skew is how far the clocks of two notifiers can be apart. What's later than that was written while the clock was ahead.
const skew = time.Minute

// due reports whether it's time to send what's there.
func (n *Notifier) due(p pile, now time.Time) bool {
	if p.Last.After(now.Add(skew)) {
		return true // it was added while the clock was ahead, so nobody knows how long it has waited
	}
	switch p.Reason {
	case alert.Baseline, alert.FirstScan, alert.NewData, alert.NewRules, alert.OtherSite, alert.OnlyPossible:
		return now.Sub(p.Last) >= n.cfg.BaselineQuiet || now.Sub(p.First) >= n.cfg.BaselineMost
	case alert.Storm:
		return now.Sub(p.Last) >= n.cfg.StormWindow/5 || now.Sub(p.First) >= n.cfg.StormWindow
	}
	return now.Sub(p.First) >= n.cfg.DigestEvery
}

// sendDigests queues the digests that are due.
func (n *Notifier) sendDigests(ctx context.Context) error {
	rows, err := n.pool.Query(ctx, `
		SELECT org_id, channel_id, reason, min(added_at), max(added_at) FROM alert_digest_items
		WHERE alert_id IS NULL GROUP BY org_id, channel_id, reason ORDER BY min(added_at)`)
	if err != nil {
		return fmt.Errorf("notifier: looking for digests: %w", err)
	}
	piles, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pile])
	if err != nil {
		return fmt.Errorf("notifier: looking for digests: %w", err)
	}
	var problems []error
	for _, p := range piles {
		if !n.due(p, n.cfg.Now()) {
			continue
		}
		err := n.sendDigest(ctx, p)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "40001" { // serialization_failure
			continue // another notifier was quicker
		}
		if err != nil {
			problems = append(problems, fmt.Errorf("notifier: digest for channel %s: %w", p.ChannelID, err))
		}
	}
	return errors.Join(problems...)
}

// sendDigest queues one digest. Everything in there sees the database as it is at the start,
// so an event that comes in meanwhile is in none of it, and waits for the next digest.
func (n *Notifier) sendDigest(ctx context.Context, p pile) error {
	return pgx.BeginTxFunc(ctx, n.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		c, err := channel.Lookup(ctx, tx, p.OrgID, p.ChannelID)
		if err != nil && !errors.Is(err, channel.ErrNotFound) {
			return err
		}
		where := []any{p.OrgID, p.ChannelID, p.Reason}
		if err != nil || !c.Enabled {
			// Nobody wants to know any more.
			_, err := tx.Exec(ctx, `DELETE FROM alert_digest_items WHERE org_id = $1 AND channel_id = $2 AND reason = $3 AND alert_id IS NULL`, where...)
			return err
		}
		s, err := summarize(ctx, tx, p)
		if err != nil || s.Total == 0 {
			return err
		}
		if n.cfg.PublicURL != "" {
			s.URL = n.cfg.PublicURL + "/monitor/events"
			switch p.Reason {
			case alert.Baseline, alert.FirstScan, alert.NewData, alert.NewRules, alert.OtherSite, alert.OnlyPossible:
				s.URL += "?first=shown" // the page leaves these out otherwise
			}
		}
		a := &alert.Alert{ID: db.NewID(), Type: alert.Digest, CreatedAt: n.cfg.Now().UTC(), Title: digestTitle(s), Summary: s}
		if err := channel.Queue(ctx, tx, p.OrgID, a, c); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			UPDATE alert_digest_items SET alert_id = $4 WHERE org_id = $1 AND channel_id = $2 AND reason = $3 AND alert_id IS NULL`, append(where, a.ID)...)
		return err
	})
}

func summarize(ctx context.Context, tx pgx.Tx, p pile) (*alert.Summary, error) {
	s := &alert.Summary{Reason: p.Reason, Counts: []alert.Count{}, Events: []alert.Event{}}
	rows, err := tx.Query(ctx, `
		SELECT i.trigger, coalesce(r.name, ''), i.site_id, coalesce(s.name, i.site_id), count(*), min(i.occurred_at), max(i.occurred_at)
		FROM alert_digest_items i LEFT JOIN sites s USING (org_id, site_id)
		LEFT JOIN alert_rules r ON r.org_id = i.org_id AND i.trigger = 'rule_' || lower(r.rule_id)
		WHERE i.org_id = $1 AND i.channel_id = $2 AND i.reason = $3 AND i.alert_id IS NULL
		GROUP BY i.trigger, r.name, i.site_id, s.name
		ORDER BY array_position($4::text[], i.trigger), lower(r.name), count(*) DESC, i.site_id`, p.OrgID, p.ChannelID, p.Reason, triggerNames())
	if err != nil {
		return nil, err
	}
	var c alert.Count
	var siteID, site *string
	var first, last time.Time
	if _, err := pgx.ForEachRow(rows, []any{&c.Trigger, &c.Rule, &siteID, &site, &c.Count, &first, &last}, func() error {
		c.Site = nil
		if siteID != nil {
			c.Site = &alert.Ref{ID: *siteID, Name: *site}
		}
		if s.Total == 0 || first.Before(s.Since) {
			s.Since = first.UTC()
		}
		if s.Total == 0 || last.After(s.Until) {
			s.Until = last.UTC()
		}
		s.Total += c.Count
		s.Counts = append(s.Counts, c)
		return nil
	}); err != nil {
		return nil, err
	}

	if p.Reason == alert.OnlyPossible {
		return s, byCVE(ctx, tx, p, s)
	}

	// What needs looking into comes before what's merely new.
	rows, err = tx.Query(ctx, `
		SELECT content FROM alert_digest_items
		WHERE org_id = $1 AND channel_id = $2 AND reason = $3 AND alert_id IS NULL
		ORDER BY trigger NOT IN ('ip_conflict', 'rogue_dhcp', 'ssh_hostkey_changed', 'open_database', 'kev_match', 'kev_named'), occurred_at, event_id LIMIT $4`, p.OrgID, p.ChannelID, p.Reason, maxListed)
	if err != nil {
		return nil, err
	}
	var raw []byte
	_, err = pgx.ForEachRow(rows, []any{&raw}, func() error {
		var e alert.Event
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		s.Events = append(s.Events, e)
		return nil
	})
	return s, err
}

// byCVE lists what's in a digest by vulnerability. The total is that of the vulnerabilities, too, and the counts are of devices.
func byCVE(ctx context.Context, tx pgx.Tx, p pile, s *alert.Summary) error {
	rows, err := tx.Query(ctx, `
		SELECT content FROM alert_digest_items WHERE org_id = $1 AND channel_id = $2 AND reason = $3 AND alert_id IS NULL ORDER BY occurred_at, event_id`, p.OrgID, p.ChannelID, p.Reason)
	if err != nil {
		return err
	}
	all := byVulnerability{all: map[string]*affected{}, sites: map[string]*atSite{}}
	var raw []byte
	if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
		e := &alert.Event{}
		if err := json.Unmarshal(raw, e); err != nil {
			return err
		}
		all.add(e)
		return nil
	}); err != nil {
		return err
	}
	s.Events, s.Total = all.list(maxListed)
	s.Counts = all.places()
	return nil
}

func triggerNames() (names []string) {
	for _, t := range alert.Triggers() {
		names = append(names, string(t))
	}
	return names
}

func digestTitle(s *alert.Summary) alert.Text {
	if s.Reason == alert.Storm {
		title := fmt.Sprintf("%d more alerts", s.Total)
		if s.Total == 1 {
			title = "1 more alert"
		}
		trigger := s.Counts[0].Trigger
		if slices.ContainsFunc(s.Counts, func(c alert.Count) bool { return c.Trigger != trigger }) {
			return alert.Say(title)
		}
		return alert.Say(title + ": " + s.Counts[0].Name())
	}
	events := fmt.Sprintf("%d events", s.Total)
	if s.Total == 1 {
		events = "1 event"
	}
	switch s.Reason {
	case alert.Baseline:
		return alert.Say(events + " on networks that are new to Panoptes")
	case alert.FirstScan:
		return alert.Say(events + " from first scans of new devices")
	case alert.NewData:
		return alert.Say(events + " from new vulnerability data")
	case alert.NewRules:
		return alert.Say(events + " from better rules for finding vulnerabilities")
	case alert.OtherSite:
		return alert.Say(events + " on web servers where another site answers now")
	case alert.OnlyPossible:
		if s.Total == 1 {
			return alert.Say("1 exploited vulnerability, not confirmed")
		}
		return alert.Say(fmt.Sprintf("%d exploited vulnerabilities, not confirmed", s.Total))
	}
	return alert.Say(events + " about devices with random MAC addresses")
}
