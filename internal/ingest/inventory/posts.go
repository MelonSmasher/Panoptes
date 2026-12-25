package inventory

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// GoneEye is an eye that isn't coming back.
type GoneEye struct {
	// At is when it was shut out or, if Silent, when the last message that it may have kept for
	// later was too old to be sent.
	At     time.Time
	Silent bool
}

// GoneEyes returns the eyes that nobody waits for any more: those that were shut out, and those
// that haven't been heard for longer than an outbox keeps anything. Nothing can still arrive from
// one that would show what it has seen meanwhile. It goes by when anything last came in, and not
// by how old that was: an eye that's back after a week sends what it has kept, the oldest first.
//
// An eye can be set up to keep things for longer, but nobody here knows about that. If it comes
// back, it's simply there again.
func GoneEyes(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) (map[string]GoneEye, error) {
	rows, err := q.Query(ctx, `SELECT e.eye_id, coalesce(k.active, false), CASE WHEN NOT k.active THEN k.revoked_at END, greatest(r.last_received, h.received_at, k.enrolled_at)
		FROM eyes e
		LEFT JOIN LATERAL (SELECT bool_or(revoked_at IS NULL) AS active, max(revoked_at) AS revoked_at, max(enrolled_at) AS enrolled_at
			FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id) k ON true
		LEFT JOIN eye_reception r ON r.org_id = e.org_id AND r.eye_id = e.eye_id
		LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
		WHERE e.org_id = $1`, org)
	type row struct {
		id             string
		active         bool
		revoked, heard *time.Time
	}
	list, err := collect(rows, err, "eyes that are gone", func(r pgx.CollectableRow) (x row, err error) {
		return x, r.Scan(&x.id, &x.active, &x.revoked, &x.heard)
	})
	gone := map[string]GoneEye{}
	for _, x := range list {
		// Never mark Silent for an eye without an active key (revoked after silence, or no key at all).
		if x.heard != nil && !x.heard.Add(outbox.DefaultMaxAge).After(now) {
			gone[x.id] = GoneEye{At: x.heard.Add(outbox.DefaultMaxAge).UTC(), Silent: x.active}
		}
		if x.revoked != nil && !x.revoked.After(now) {
			if g, ok := gone[x.id]; ok && g.At.Before(x.revoked.UTC()) {
				gone[x.id] = GoneEye{At: g.At, Silent: false}
			} else {
				gone[x.id] = GoneEye{At: x.revoked.UTC(), Silent: false}
			}
		}
	}
	return gone, err
}

var (
	_ absence.PostLoader    = absenceLoader{}
	_ absence.GlimpseLoader = absenceLoader{}
)

// Posts implements absence.PostLoader. A switch only has one once nobody reads it any more: until
// then, there's nothing to say about where it looks.
func (l absenceLoader) Posts(ctx context.Context, org identity.OrgID) ([]absence.Post, error) {
	gone, err := GoneEyes(ctx, l.Tx, org, l.now)
	if err != nil {
		return nil, err
	}
	type row struct {
		reporter, eye, space string
		network              *netip.Prefix
		from, until          *time.Time
		sweep, ask           *time.Duration
		replaced, attached   bool
	}
	rows, err := l.Query(ctx, `SELECT p.reporter, p.eye_id, coalesce(p.address_space_id, ''), p.cidr, p.posted_from, p.posted_until,
			(SELECT s.every FROM range_schedules s WHERE s.org_id = p.org_id AND s.range_id = p.range_id AND NOT p.on_link AND s.method IN ('arp_sweep', 'ip_sweep')),
			(SELECT s.every FROM range_schedules s WHERE s.org_id = p.org_id AND s.range_id = p.range_id AND p.on_link AND s.method = 'ipv6_probe'),
			p.posted_until IS NOT NULL AND EXISTS (SELECT 1 FROM watch_posts n WHERE n.org_id = p.org_id AND n.reporter = p.reporter AND n.posted_until IS NULL),
			NOT p.on_link AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = p.org_id AND r.range_id = p.range_id AND r.kind = 'attached')
		FROM watch_posts p WHERE p.org_id = $1 ORDER BY p.post_id COLLATE "C"`, org)
	list, err := collect(rows, err, "who looks where", func(r pgx.CollectableRow) (x row, err error) {
		return x, r.Scan(&x.reporter, &x.eye, &x.space, &x.network, &x.from, &x.until, &x.sweep, &x.ask, &x.replaced, &x.attached)
	})
	if err != nil {
		return nil, err
	}
	var out []absence.Post
	for _, x := range list {
		p := absence.Post{Reporter: x.reporter, Space: identity.SpaceID(x.space)}
		if x.until != nil {
			p.Until = x.until.UTC()
		}
		if g, ok := gone[x.eye]; ok && (p.Until.IsZero() || p.Until.After(g.At)) {
			p.Until = g.At
		}
		if x.network == nil {
			if !p.Until.IsZero() && !x.replaced {
				out = append(out, p)
			}
			continue
		}
		p.Prefix, p.Attached = *x.network, x.attached
		if x.from != nil {
			p.From = x.from.UTC()
		}
		switch {
		case x.sweep != nil:
			p.Swept, p.Every = true, *x.sweep
		case x.ask != nil:
			p.Every = *x.ask
		}
		out = append(out, p)
	}
	for id, g := range gone {
		out = append(out, absence.Post{Reporter: id, Until: g.At})
	}
	slices.SortStableFunc(out, func(a, b absence.Post) int { return a.Until.Compare(b.Until) })
	return out, nil
}
