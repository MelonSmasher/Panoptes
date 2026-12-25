package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// post is a place where an eye is to look, or for a polled device, that the eye is to read it.
type post struct {
	Reporter, Eye, Range, Space string
	Prefix                      netip.Prefix // not set for a polled device
	OnLink                      bool
}

// place is a post without the eye that reads a polled device, which can change.
func (p post) place() post { p.Eye = ""; return p }

// syncPosts compares where eyes are to look with what's on record, and writes down what has
// changed, as of now.
func syncPosts(ctx context.Context, tx pgx.Tx, org string, n *network, now time.Time) error {
	fail := func(err error) error { return fmt.Errorf("ingest: recording who looks where: %w", err) }
	want := map[post]post{}
	add := func(p post) { want[p.place()] = p }
	for _, r := range n.ranges {
		add(post{Reporter: r.Eye, Eye: r.Eye, Range: r.ID, Space: r.Space, Prefix: r.Prefix})
	}
	for _, d := range n.devices {
		if d.Eye != "" {
			add(post{Reporter: d.ID, Eye: d.Eye})
		}
	}
	// Nobody makes ranges of IPv6 networks, but the addresses that answered show which ones are on
	// the link of a range.
	rows, _ := tx.Query(ctx, `SELECT address_space_id, network(set_masklen(ip, 64))::cidr, min(link) FROM address_links
		WHERE org_id = $1 AND family(ip) = 6 GROUP BY 1, 2 HAVING count(DISTINCT link) = 1`, org)
	var space, link string
	var network netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&space, &network, &link}, func() error {
		for _, r := range n.ranges {
			if r.Attached && r.Space == space && n.linkOf(r.Eye, r.Interface, space) == link {
				add(post{Reporter: r.Eye, Eye: r.Eye, Range: r.ID, Space: space, Prefix: network, OnLink: true})
			}
		}
		return nil
	}); err != nil {
		return fail(err)
	}

	rows, _ = tx.Query(ctx, `SELECT post_id, reporter, eye_id, coalesce(range_id, ''), coalesce(address_space_id, ''), cidr, on_link FROM watch_posts
		WHERE org_id = $1 AND posted_until IS NULL ORDER BY post_id COLLATE "C" FOR UPDATE`, org)
	type current struct {
		id string
		post
	}
	have, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c current, err error) {
		var network *netip.Prefix
		err = row.Scan(&c.id, &c.Reporter, &c.Eye, &c.Range, &c.Space, &network, &c.OnLink)
		if network != nil {
			c.Prefix = *network
		}
		return c, err
	})
	if err != nil {
		return fail(err)
	}
	for _, c := range have {
		w, still := want[c.place()]
		delete(want, c.place())
		if c.OnLink && !still {
			// That nobody has answered there lately doesn't mean that the eye isn't there any more.
			still = slices.ContainsFunc(n.ranges, func(r rangeRow) bool {
				return r.ID == c.Range && r.Attached && r.Eye == c.Eye && r.Space == c.Space
			})
			w = c.post
		}
		switch {
		case !still:
			_, err = tx.Exec(ctx, `UPDATE watch_posts SET posted_until = greatest(posted_from, $3) WHERE org_id = $1 AND post_id = $2`, org, c.id, now)
		case w.Eye != c.Eye:
			_, err = tx.Exec(ctx, `UPDATE watch_posts SET eye_id = $3 WHERE org_id = $1 AND post_id = $2`, org, c.id, w.Eye)
		}
		if err != nil {
			return fail(err)
		}
	}
	for _, p := range want {
		var network *netip.Prefix
		if p.Prefix.IsValid() {
			network = &p.Prefix
		}
		// One that's new here may have been looking for longer. One that's back hasn't.
		if _, err := tx.Exec(ctx, `INSERT INTO watch_posts (org_id, post_id, reporter, eye_id, range_id, address_space_id, cidr, on_link, posted_from)
			SELECT $1, $2, $3, $4, nullif($5, ''), nullif($6, ''), $7::cidr, $8, CASE WHEN EXISTS (SELECT 1 FROM watch_posts o WHERE o.org_id = $1 AND o.reporter = $3
				AND o.address_space_id IS NOT DISTINCT FROM nullif($6, '') AND o.cidr IS NOT DISTINCT FROM $7::cidr) THEN $9::timestamptz END
			ON CONFLICT DO NOTHING`, org, db.NewID(), p.Reporter, p.Eye, p.Range, p.Space, network, p.OnLink, now); err != nil {
			return fail(err)
		}
	}
	return nil
}

// byEye replaces the switches among those who had seen devices last by the eyes that read them,
// because those are what people know about.
func byEye(ctx context.Context, tx pgx.Tx, gone *identity.Absence) error {
	switches := map[string]string{}
	for _, s := range gone.Stale {
		for _, r := range s.Unwatched {
			switches[r] = ""
		}
	}
	if len(switches) == 0 {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ON (reporter) reporter, eye_id FROM watch_posts WHERE org_id = $1 AND range_id IS NULL
		ORDER BY reporter, posted_until DESC NULLS FIRST`, string(gone.Org))
	var reporter, eye string
	if _, err := pgx.ForEachRow(rows, []any{&reporter, &eye}, func() error { switches[reporter] = eye; return nil }); err != nil {
		return fmt.Errorf("ingest: finding out who read the switches: %w", err)
	}
	for i := range gone.Stale {
		var eyes []string
		for _, r := range gone.Stale[i].Unwatched {
			if e := switches[r]; e != "" {
				r = e
			}
			eyes = append(eyes, r)
		}
		slices.Sort(eyes)
		gone.Stale[i].Unwatched = slices.Compact(eyes)
	}
	return nil
}

// tellLastWatches says once for each eye that nobody looks any more where it did, with how many
// devices that has made stale.
func tellLastWatches(ctx context.Context, tx *inventory.Tx, org string, now time.Time, ch *identity.Changes) error {
	devices := map[string]uint32{}
	for _, ev := range ch.Events {
		for _, eye := range ev.Unwatched {
			devices[eye]++
		}
	}
	if len(devices) == 0 {
		return nil
	}
	gone, err := inventory.GoneEyes(ctx, tx, identity.OrgID(org), now)
	if err != nil {
		return err
	}
	rows, _ := tx.Query(ctx, `SELECT e.eye_id, e.site_id, e.name, (SELECT max(posted_until) FROM watch_posts p WHERE p.org_id = e.org_id AND p.eye_id = e.eye_id)
		FROM eyes e WHERE e.org_id = $1 ORDER BY e.eye_id COLLATE "C"`, org)
	type eye struct {
		ID, Site, Name string
		Left           *time.Time
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return fmt.Errorf("ingest: reading the eyes: %w", err)
	}
	for _, e := range eyes {
		n := devices[e.ID]
		if n == 0 {
			continue
		}
		at, reason := now, eventsv1.EyeLastWatch_REASON_UNASSIGNED
		if e.Left != nil {
			at = *e.Left
		}
		if g, ok := gone[e.ID]; ok {
			at, reason = g.At, eventsv1.EyeLastWatch_REASON_REVOKED
			if g.Silent {
				reason = eventsv1.EyeLastWatch_REASON_SILENT
			}
		}
		var first bool
		if err := tx.QueryRow(ctx, `INSERT INTO eye_last_watches AS l (org_id, eye_id, left_at, devices) VALUES ($1, $2, $3, $4)
			ON CONFLICT (org_id, eye_id, left_at) DO UPDATE SET devices = l.devices + EXCLUDED.devices RETURNING xmax = 0`, org, e.ID, at, n).Scan(&first); err != nil {
			return fmt.Errorf("ingest: noting an eye's last watch: %w", err)
		}
		if first {
			tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_EyeLastWatch{EyeLastWatch: &eventsv1.EyeLastWatch{
				SiteId: e.Site, EyeId: e.ID, EyeName: e.Name, Reason: reason, LeftAt: timestamppb.New(at), Devices: n,
			}}})
		}
	}
	return nil
}

// endUnwatchedServices ends what an eye heard that isn't coming back. Nobody asks again for those,
// so without this they would stay for ever.
func (i *Ingest) endUnwatchedServices(ctx context.Context, tx *inventory.Tx, org string, now time.Time) error {
	gone, err := inventory.GoneEyes(ctx, tx, identity.OrgID(org), now)
	if err != nil {
		return err
	}
	var ids []string
	for id, g := range gone {
		if !g.At.Add(i.cfg.Freshness).After(now) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	return endServices(ctx, tx, `DELETE FROM passive_services WHERE org_id = $1 AND reporter = ANY($2) RETURNING `+endedColumns("")+`, $3::timestamptz, 'unwatched'`, org, ids, now)
}
