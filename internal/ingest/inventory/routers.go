package inventory

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

var (
	_ identity.RouterLoader  = (*Tx)(nil)
	_ identity.AgingLoader   = (*Tx)(nil)
	_ identity.GlimpseLoader = (*Tx)(nil)
)

// caches are tables in the form that a query takes a list of them.
type caches struct {
	routers, contexts []string
	since             []time.Time
}

func cachesOf(tables []identity.TableSince) caches {
	c := caches{routers: []string{}, contexts: []string{}, since: []time.Time{}}
	for _, t := range tables {
		c.routers, c.contexts, c.since = append(c.routers, t.Table.Router), append(c.contexts, t.Table.Context), append(c.since, t.Since)
	}
	return c
}

// PollTimes implements identity.RouterLoader.
func (t *Tx) PollTimes(ctx context.Context, org identity.OrgID, tables []identity.TableSince) ([]identity.PollTime, error) {
	c := cachesOf(tables)
	rows, err := t.Query(ctx, `SELECT p.infrastructure_device_id, p.context, p.polled_at
		FROM unnest($2::text[], $3::text[], $4::timestamptz[]) AS k (router, context, since)
		JOIN router_polls p ON p.org_id = $1 AND p.infrastructure_device_id = k.router AND p.context = k.context
			AND p.polled_at >= coalesce((SELECT max(o.polled_at) FROM router_polls o
				WHERE o.org_id = $1 AND o.infrastructure_device_id = k.router AND o.context = k.context AND o.polled_at < k.since), k.since)
		ORDER BY 1, 2, 3`, org, c.routers, c.contexts, c.since)
	return collect(rows, err, "when routers were polled", func(row pgx.CollectableRow) (identity.PollTime, error) {
		var p identity.PollTime
		err := row.Scan(&p.Table.Router, &p.Table.Context, &p.At)
		p.At = p.At.UTC()
		return p, err
	})
}

// Listings implements identity.RouterLoader. Whoever reads those of an address has its record
// locked, and whoever adds a poll of a table has the switches to itself.
func (t *Tx) Listings(ctx context.Context, org identity.OrgID, addrs []identity.AddrKey, tables []identity.TableSince) ([]identity.Listing, error) {
	a, c := columnsOf(addrs), cachesOf(tables)
	rows, err := t.Query(ctx, `
		WITH wanted AS (
			SELECT l.listing_id FROM unnest($2::text[], $3::inet[]) AS k (space, ip)
				JOIN router_listings l ON l.org_id = $1 AND l.address_space_id = k.space AND l.ip = k.ip
			UNION SELECT l.listing_id FROM unnest($4::text[], $5::text[], $6::timestamptz[]) AS k (router, context, since)
				JOIN router_listings l ON l.org_id = $1 AND l.infrastructure_device_id = k.router AND l.context = k.context AND (l.end_at IS NULL OR l.end_at > k.since)),
		newest AS MATERIALIZED (SELECT infrastructure_device_id, context, max(polled_at) AS at FROM router_polls WHERE org_id = $1 GROUP BY 1, 2)
		SELECT l.listing_id, l.infrastructure_device_id, l.context, l.address_space_id, l.ip, l.mac, l.site_id, l.floor_at, l.first_at,
			coalesce(l.last_at, n.at, l.first_at), l.end_at, l.poll_interval, l.back_at
		FROM wanted JOIN router_listings l ON l.org_id = $1 AND l.listing_id = wanted.listing_id
		LEFT JOIN newest n USING (infrastructure_device_id, context)
		ORDER BY l.listing_id COLLATE "C"`, org, a.spaces, a.ips, c.routers, c.contexts, c.since)
	return collect(rows, err, "what routers list", func(row pgx.CollectableRow) (identity.Listing, error) {
		var l identity.Listing
		var mac net.HardwareAddr
		var floor, end, back *time.Time
		err := row.Scan((*string)(&l.ID), &l.Table.Router, &l.Table.Context, (*string)(&l.Addr.Space), &l.Addr.IP, &mac, (*string)(&l.Site),
			&floor, &l.First, &l.Last, &end, &l.Interval, &back)
		l.MAC, l.Floor, l.First, l.Last, l.End = toMAC(mac), utc(floor), l.First.UTC(), l.Last.UTC(), utc(end)
		l.Back = utc(back)
		return l, err
	})
}

// Unsettled implements identity.RouterLoader.
func (t *Tx) Unsettled(ctx context.Context, org identity.OrgID, addrs []identity.AddrKey, timer bool) ([]identity.Unsettled, error) {
	c := columnsOf(addrs)
	rows, err := t.Query(ctx, `SELECT u.address_space_id, u.ip, u.since, coalesce(u.announced_device_id, '') FROM unsettled_addresses u
		WHERE u.org_id = $1 AND ($4 OR EXISTS (SELECT 1 FROM unnest($2::text[], $3::inet[]) AS k (space, ip) WHERE k.space = u.address_space_id AND k.ip = u.ip))
		ORDER BY u.address_space_id COLLATE "C", u.ip`, org, c.spaces, c.ips, timer)
	return collect(rows, err, "unsettled addresses", func(row pgx.CollectableRow) (identity.Unsettled, error) {
		var u identity.Unsettled
		err := row.Scan((*string)(&u.Addr.Space), &u.Addr.IP, &u.Since, (*string)(&u.Announced))
		u.Since = u.Since.UTC()
		return u, err
	})
}

// Aging implements identity.AgingLoader. It's only asked about the few hosts that went quiet while a
// router still lists them.
func (t *Tx) Aging(ctx context.Context, org identity.OrgID, tables []identity.Table, now time.Time) ([]identity.Table, error) {
	routers, contexts := each(tables, func(t identity.Table) string { return t.Router }), each(tables, func(t identity.Table) string { return t.Context })
	rows, err := t.Query(ctx, `
		WITH gone AS MATERIALIZED (
			SELECT b.address_space_id, b.ip, b.mac, b.closed_at, b.closed_at + $5::interval AS until, greatest(b.opened_at, b.last_confirmed_alive) AS alive FROM bindings b
			WHERE b.org_id = $1 AND b.closed_at IS NOT NULL AND b.relevant_until > $4::timestamptz - $6::interval
				AND b.close_reason = 'absent' AND b.mac IS NOT NULL AND b.closed_at > $4::timestamptz - $6::interval AND b.closed_at <= $4::timestamptz - $5::interval
				AND NOT EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = $1 AND o.address_space_id = b.address_space_id AND o.ip = b.ip
					AND o.opened_at > b.closed_at AND o.opened_at <= b.closed_at + $5::interval))
		SELECT k.router, k.context FROM unnest($2::text[], $3::text[]) AS k (router, context)
		CROSS JOIN gone g
		CROSS JOIN LATERAL (SELECT coalesce(l.end_at <= g.until, false) AS dropped, l.end_at FROM router_listings l
			WHERE l.org_id = $1 AND l.address_space_id = g.address_space_id AND l.ip = g.ip AND l.infrastructure_device_id = k.router AND l.context = k.context
				AND l.mac = g.mac AND l.first_at <= g.closed_at AND (l.end_at IS NULL OR l.end_at > g.alive)
			ORDER BY l.first_at DESC LIMIT 1) l
		-- One that says whom it reaches gives a host back by that (see identity.Listing).
		WHERE NOT EXISTS (SELECT 1 FROM router_states d WHERE d.org_id = $1 AND d.infrastructure_device_id = k.router AND d.context = k.context
			AND d.told_from IS NOT NULL AND d.reached_at > $4::timestamptz - $5::interval)
		GROUP BY 1, 2 HAVING count(DISTINCT l.end_at) FILTER (WHERE l.dropped) > count(*) FILTER (WHERE NOT l.dropped)
		ORDER BY 1, 2`, org, routers, contexts, now, identity.Lasting, EvidenceKept)
	return collect(rows, err, "which routers forget hosts", func(row pgx.CollectableRow) (x identity.Table, err error) {
		return x, row.Scan(&x.Router, &x.Context)
	})
}

type pollRow struct {
	Router  string    `json:"infrastructure_device_id"`
	Context string    `json:"context"`
	At      time.Time `json:"polled_at"`
}

type listingRow struct {
	ID       string       `json:"listing_id"`
	Router   string       `json:"infrastructure_device_id"`
	Context  string       `json:"context"`
	Space    string       `json:"address_space_id"`
	IP       string       `json:"ip"`
	MAC      identity.MAC `json:"mac"`
	Site     string       `json:"site_id"`
	Floor    *time.Time   `json:"floor_at"`
	First    time.Time    `json:"first_at"`
	Last     *time.Time   `json:"last_at"`
	End      *time.Time   `json:"end_at"`
	Back     *time.Time   `json:"back_at"`
	Interval string       `json:"poll_interval"`
}

type unsettledRow struct {
	Space     string    `json:"address_space_id"`
	IP        string    `json:"ip"`
	Since     time.Time `json:"since"`
	Announced *string   `json:"announced_device_id"`
}

// writeRouters writes what the routers' caches said.
func (t *Tx) writeRouters(ctx context.Context, ch *identity.Changes) error {
	if len(ch.PollTimes) > 0 {
		rows := each(ch.PollTimes, func(p identity.PollTime) pollRow { return pollRow{p.Table.Router, p.Table.Context, p.At} })
		if _, err := t.exec(ctx, "when routers were polled", `INSERT INTO router_polls (org_id, infrastructure_device_id, context, polled_at)
			SELECT $1::text, infrastructure_device_id, context, polled_at FROM jsonb_populate_recordset(NULL::router_polls, $2) ON CONFLICT DO NOTHING`, rows); err != nil {
			return err
		}
		// These stay for longer.
		if _, err := t.exec(ctx, "on which days routers were polled", `INSERT INTO router_days AS d (org_id, infrastructure_device_id, context, day, hours, named)
			SELECT $1::text, infrastructure_device_id, context, (polled_at AT TIME ZONE 'UTC')::date, bit_or(1 << extract(hour FROM polled_at AT TIME ZONE 'UTC')::integer), bit_or(1 << extract(hour FROM polled_at AT TIME ZONE 'UTC')::integer)
			FROM jsonb_populate_recordset(NULL::router_polls, $2) GROUP BY 1, 2, 3, 4 ORDER BY 2, 3, 4
			ON CONFLICT (org_id, infrastructure_device_id, context, day) DO UPDATE SET hours = d.hours | EXCLUDED.hours, named = d.named | EXCLUDED.named WHERE d.named | EXCLUDED.named <> d.named`, rows); err != nil {
			return err
		}
	}
	if len(ch.RemoveListings) > 0 {
		if _, err := t.Exec(ctx, `DELETE FROM router_listings WHERE org_id = $1 AND listing_id = ANY($2)`, t.org, texts(ch.RemoveListings)); err != nil {
			return fmt.Errorf("inventory: writing what routers list: %w", err)
		}
	}
	if len(ch.Listings) > 0 {
		rows := each(ch.Listings, func(l identity.Listing) listingRow {
			r := listingRow{
				ID: string(l.ID), Router: l.Table.Router, Context: l.Table.Context, Space: string(l.Addr.Space), IP: l.Addr.IP.String(), MAC: l.MAC, Site: string(l.Site),
				Floor: timeOrNull(l.Floor), First: l.First, End: timeOrNull(l.End), Back: timeOrNull(l.Back), Interval: interval(l.Interval),
			}
			if !l.End.IsZero() { // until then, it's the newest poll of the table
				r.Last = &l.Last
			}
			return r
		})
		if _, err := t.exec(ctx, "what routers list", `INSERT INTO router_listings (org_id, listing_id, infrastructure_device_id, context, address_space_id, ip, mac, site_id,
				floor_at, first_at, last_at, end_at, back_at, poll_interval)
			SELECT $1::text, listing_id, infrastructure_device_id, context, address_space_id, ip, mac, site_id, floor_at, first_at, last_at, end_at, back_at, poll_interval
			FROM jsonb_populate_recordset(NULL::router_listings, $2)
			ON CONFLICT (org_id, listing_id) DO UPDATE SET floor_at = EXCLUDED.floor_at, first_at = EXCLUDED.first_at, last_at = EXCLUDED.last_at, end_at = EXCLUDED.end_at,
				back_at = EXCLUDED.back_at, site_id = EXCLUDED.site_id, poll_interval = EXCLUDED.poll_interval`, rows); err != nil {
			return err
		}
	}
	if len(ch.Settled) > 0 {
		c := columnsOf(ch.Settled)
		if _, err := t.Exec(ctx, `DELETE FROM unsettled_addresses u USING unnest($2::text[], $3::inet[]) AS k (space, ip)
			WHERE u.org_id = $1 AND u.address_space_id = k.space AND u.ip = k.ip`, t.org, c.spaces, c.ips); err != nil {
			return fmt.Errorf("inventory: settling addresses: %w", err)
		}
	}
	if len(ch.Unsettled) == 0 {
		return nil
	}
	rows := each(ch.Unsettled, func(u identity.Unsettled) unsettledRow {
		r := unsettledRow{Space: string(u.Addr.Space), IP: u.Addr.IP.String(), Since: u.Since}
		if u.Announced != "" {
			id := string(u.Announced)
			r.Announced = &id
		}
		return r
	})
	_, err := t.exec(ctx, "unsettled addresses", `INSERT INTO unsettled_addresses (org_id, address_space_id, ip, since, announced_device_id)
		SELECT $1::text, address_space_id, ip, since, announced_device_id FROM jsonb_populate_recordset(NULL::unsettled_addresses, $2)
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET since = EXCLUDED.since, announced_device_id = EXCLUDED.announced_device_id`, rows)
	return err
}
