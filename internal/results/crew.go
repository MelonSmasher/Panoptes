package results

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// siteWaits is how long the devices of a site wait for its own workers when none of them is heard any more. After that, workers without
// sites do them. The functions scan_workers and note_worker_joined in the database have it too.
const siteWaits = time.Hour

// lane is where a job waits for a worker: an address space, or what the own workers of one site there do. Jobs of a lane without a site are for
// the workers that have none.
type lane struct{ space, site string }

// crew are the workers of an organization that haven't been shut out.
type crew []member

type member struct {
	id            string
	places        int // 0 if it isn't there right now, or waits for its host's firewall guard
	spaces, sites []string
	// heard is when it was last heard, and since the time from which on it has been, without a break of two minutes.
	heard, since time.Time
	// steadyUntil is until when it had last been there for at least an hour, before a break. 1970 if it never has.
	steadyUntil time.Time
	// silent: it has been let in, and has never said anything.
	silent bool
	// ignores: it has sites, and its version doesn't know that yet.
	ignores bool
}

func loadCrew(ctx context.Context, q db.Querier, org string, now time.Time) (crew, error) {
	rows, _ := q.Query(ctx, `
		SELECT w.worker_id, CASE WHEN w.checked_at > $2 AND w.waits_for_guard = '' THEN CASE WHEN w.places > 0 THEN w.places ELSE $3 END ELSE 0 END, a.spaces,
			CASE WHEN w.knows_sites OR w.checked_at IS NULL THEN ARRAY(SELECT s.site_id FROM worker_sites s WHERE s.org_id = w.org_id AND s.worker_id = w.worker_id ORDER BY 1) ELSE '{}' END,
			least(greatest(w.checked_at, k.enrolled_at), $4), coalesce(w.joined_at, k.enrolled_at), coalesce(w.steady_until, 'epoch'), w.checked_at IS NULL, w.checked_at IS NOT NULL AND NOT w.knows_sites AND EXISTS (SELECT 1 FROM worker_sites s WHERE s.org_id = w.org_id AND s.worker_id = w.worker_id)
		FROM workers w JOIN worker_keys k ON k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL
		JOIN LATERAL (SELECT array_agg(x.address_space_id ORDER BY x.address_space_id) AS spaces FROM worker_address_spaces x WHERE x.org_id = w.org_id AND x.worker_id = w.worker_id) a ON a.spaces IS NOT NULL
		WHERE w.org_id = $1 ORDER BY w.worker_id`, org, now.Add(-live), usualPlaces, now)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (m member, err error) {
		return m, row.Scan(&m.id, &m.places, &m.spaces, &m.sites, &m.heard, &m.since, &m.steadyUntil, &m.silent, &m.ignores)
	})
	if err != nil {
		return nil, fmt.Errorf("results: listing the workers: %w", err)
	}
	return list, nil
}

// bySite reports whether any worker is only for some sites. If none is, everybody does everything, and nobody has to know where a device is.
func (c crew) bySite() bool {
	return slices.ContainsFunc(c, func(m member) bool { return len(m.sites) > 0 })
}

// laneOf returns where a device at a site goes. ok is false while it waits for its site's own workers. They have to have been away for an hour before
// others step in, and one of those has to have been there for all of such an hour: or else it could be the center that was away, and nobody knows
// anything about the site's own. After that, a break of the center's or of the others changes nothing, until one of the site's own is heard.
func (c crew) laneOf(space, site string, now time.Time) (l lane, ok bool) {
	own, there := false, false
	var heard, steady time.Time // the last of the site's own, and until when one of the others was there for an hour
	for _, m := range c {
		switch {
		case !slices.Contains(m.spaces, space):
		case len(m.sites) == 0 && m.places > 0 && !m.ignores:
			until := m.steadyUntil
			if !m.since.After(now.Add(-siteWaits)) {
				until = now
			}
			steady = later(steady, until)
		case site != "" && slices.Contains(m.sites, site):
			own, heard, there = true, later(heard, m.heard), there || m.places > 0
		}
	}
	if own && steady.Before(heard.Add(siteWaits)) {
		return lane{space, site}, there
	}
	return lane{space: space}, true
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// serves reports whether anybody will still get the jobs of a lane. For one with a site, that's only until its devices go to others.
func (c crew) serves(l lane, now time.Time) bool {
	if l.site != "" {
		is, _ := c.laneOf(l.space, l.site, now)
		return is == l
	}
	return slices.ContainsFunc(c, func(m member) bool { return slices.Contains(m.spaces, l.space) && len(m.sites) == 0 })
}

// circle is some lanes and the live workers that they share, if only by way of others.
type circle struct {
	lanes   []lane
	places  int // of all of its workers
	workers int
	at      map[lane]int // the places of the workers that each lane has
}

// circles returns those of an organization. Where workers share only some of their lanes, one of those can keep the others waiting.
func (c crew) circles() (list []*circle) {
	for _, m := range c {
		if m.places == 0 {
			continue
		}
		joined := &circle{places: m.places, workers: 1, at: map[lane]int{}}
		for _, space := range m.spaces {
			if len(m.sites) == 0 {
				joined.at[lane{space: space}] = m.places
			}
			for _, site := range m.sites {
				joined.at[lane{space, site}] = m.places
			}
		}
		list = slices.DeleteFunc(list, func(c *circle) bool {
			if !slices.ContainsFunc(c.lanes, func(l lane) bool { return joined.at[l] > 0 }) {
				return false
			}
			joined.places += c.places
			joined.workers += c.workers
			for l, n := range c.at {
				joined.at[l] += n
			}
			return true
		})
		joined.lanes = slices.SortedFunc(maps.Keys(joined.at), compareLanes)
		list = append(list, joined)
	}
	return list
}

func compareLanes(a, b lane) int {
	return slices.Compare([]string{a.space, a.site}, []string{b.space, b.site})
}

// split returns lanes as two lists, for unnest.
func split(lanes []lane) (spaces, sites []string) {
	spaces, sites = []string{}, []string{} // never NULL
	for _, l := range lanes {
		spaces, sites = append(spaces, l.space), append(sites, l.site)
	}
	return spaces, sites
}

// spaces returns the address spaces of a circle, each once.
func (c *circle) spaces() []string {
	list, _ := split(c.lanes)
	slices.Sort(list)
	return slices.Compact(list)
}

// desk says on which lane the devices that are due go. Nil: every worker does everything, so there's only one for each address space.
type desk struct {
	crew crew
	now  time.Time
	// owned are the lanes of sites that have workers of their own. Whatever isn't at one of those is for the workers without sites.
	ownedSpaces, ownedSites []string
	// never is what this installation never scans.
	never []netip.Prefix
}

// sitesAtOnce is how many devices one round finds the site of. The others have their turn in the next one.
const sitesAtOnce = 500

// desk returns what jobs are handed out by, and has the site worked out of the devices that are due for the first time. more says that
// there are others left.
func (c crew) desk(ctx context.Context, tx pgx.Tx, org string, now time.Time, never []netip.Prefix) (d *desk, more bool, err error) {
	if !slices.ContainsFunc(c, func(m member) bool { return len(m.sites) > 0 }) {
		return nil, false, nil
	}
	// Two lists, because each has an index that leads right there. Mostly, both are empty, and then the schedule isn't touched at all.
	rows, _ := tx.Query(ctx, `
		WITH due AS (SELECT device_id, address_space_id FROM enrichment_schedule s WHERE org_id = $1 AND at_site IS NULL AND due_at <= $2 ORDER BY due_at LIMIT $3 FOR UPDATE SKIP LOCKED),
			rounds AS (SELECT s.device_id, s.address_space_id FROM device_block_state b JOIN enrichment_schedule s USING (org_id, device_id, address_space_id)
				WHERE b.org_id = $1 AND b.manual_next_block IS NOT NULL AND b.round_at <= $2 AND s.at_site IS NULL AND s.due_at > $2 LIMIT $3 FOR UPDATE OF s SKIP LOCKED)
		SELECT * FROM due UNION ALL SELECT * FROM rounds`, org, now, sitesAtOnce)
	unknown, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k schedKey, err error) { return k, row.Scan(&k.device, &k.space) })
	if err == nil && len(unknown) > 0 {
		devices, spaces := make([]string, len(unknown)), make([]string, len(unknown))
		for i, k := range unknown {
			devices[i], spaces[i] = k.device, k.space
		}
		_, err = tx.Exec(ctx, `
			UPDATE enrichment_schedule s SET at_site = coalesce(`+atSite("$1", "n.device", "n.space", "$4", never...)+`, '') FROM unnest($2::text[], $3::text[]) AS n (device, space)
			WHERE s.org_id = $1 AND s.device_id = n.device AND s.address_space_id = n.space`, org, devices, spaces, now)
	}
	if err != nil {
		return nil, false, fmt.Errorf("results: finding out at which sites the devices are that are due: %w", err)
	}
	d = &desk{crew: c, now: now, never: never}
	d.ownedSpaces, d.ownedSites = c.owned(now)
	return d, len(unknown) >= sitesAtOnce, nil
}

// owned returns the lanes of sites that have workers of their own, as two lists that are never NULL.
func (c crew) owned(now time.Time) (spaces, sites []string) {
	spaces, sites = []string{}, []string{}
	for _, m := range c {
		for _, space := range m.spaces {
			for _, site := range m.sites {
				if l, _ := c.laneOf(space, site, now); l.site != "" {
					spaces, sites = append(spaces, space), append(sites, site)
				}
			}
		}
	}
	return spaces, sites
}

// inLine is an SQL condition for the schedule's row s, with its arguments, the first of which gets the number n: that its device goes on one of
// these lanes.
func (d *desk) inLine(lanes []lane, n int) (sql string, args []any) {
	if d == nil {
		return "true", nil
	}
	own, others := []lane{}, []string{} // never NULL
	for _, l := range lanes {
		if l.site == "" {
			others = append(others, l.space)
		} else {
			own = append(own, l)
		}
	}
	// As simple as it can be, since each round asks this: with one address space, enrichment_schedule_at_site leads past everybody who waits for
	// somebody else.
	spaces, sites := split(own)
	mine, rest := fmt.Sprintf(`(s.address_space_id, s.at_site) IN (SELECT * FROM unnest($%d::text[], $%d::text[]))`, n, n+1),
		fmt.Sprintf(`s.address_space_id = ANY ($%d::text[]) AND (s.address_space_id, s.at_site) NOT IN (SELECT * FROM unnest($%d::text[], $%d::text[]))`, n, n+1, n+2)
	switch one := slices.Compact(slices.Clone(spaces)); {
	case len(others) == 0 && len(one) == 1:
		return fmt.Sprintf(`s.at_site IS NOT NULL AND s.address_space_id = $%d AND s.at_site = ANY ($%d::text[])`, n, n+1), []any{one[0], sites}
	case len(others) == 0:
		return `s.at_site IS NOT NULL AND ` + mine, []any{spaces, sites}
	case len(own) == 0:
		return `s.at_site IS NOT NULL AND ` + rest, []any{others, d.ownedSpaces, d.ownedSites}
	}
	return fmt.Sprintf(`s.at_site IS NOT NULL AND (%s OR s.address_space_id = ANY ($%d::text[]) AND (s.address_space_id, s.at_site) NOT IN (SELECT * FROM unnest($%d::text[], $%d::text[])))`, mine, n+2, n+3, n+4),
		[]any{spaces, sites, others, d.ownedSpaces, d.ownedSites}
}

// laneOf returns where a device goes that inLine has let through.
func (d *desk) laneOf(space string, site *string) lane {
	if d == nil || site == nil {
		return lane{space: space}
	}
	l, _ := d.crew.laneOf(space, *site, d.now)
	return l
}

// sure makes sure that the devices which are about to get a job are still where they were. Those that aren't are left out, and go where they
// belong the next time.
func (d *desk) sure(ctx context.Context, tx pgx.Tx, org string, list []due) ([]due, error) {
	if d == nil || len(list) == 0 {
		return list, nil
	}
	var devices, spaces []string
	for _, one := range list {
		devices, spaces = append(devices, one.device), append(spaces, one.space)
	}
	rows, _ := tx.Query(ctx, `
		UPDATE enrichment_schedule s SET at_site = n.site FROM (
			SELECT x.device, x.space, coalesce(`+atSite("$1", "x.device", "x.space", "$4", d.never...)+`, '') AS site FROM unnest($2::text[], $3::text[]) AS x (device, space)) n
		WHERE s.org_id = $1 AND s.device_id = n.device AND s.address_space_id = n.space AND s.at_site IS DISTINCT FROM n.site RETURNING s.device_id, s.address_space_id`, org, devices, spaces, d.now)
	moved, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k schedKey, err error) { return k, row.Scan(&k.device, &k.space) })
	if err != nil {
		return nil, fmt.Errorf("results: making sure where the devices are: %w", err)
	}
	return slices.DeleteFunc(list, func(one due) bool { return slices.Contains(moved, one.key()) }), nil
}

// late reports whether a usual scan that this circle's workers have to do has been waiting for too long. What waits for others doesn't count.
func (c *circle) late(ctx context.Context, tx pgx.Tx, org string, d *desk, now time.Time) (late bool, err error) {
	in, args := d.inLine(c.lanes, 4)
	err = tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM enrichment_schedule s WHERE s.org_id = $1 AND s.address_space_id = ANY ($2) AND s.due_at < $3 AND `+in+`)`,
		append([]any{org, c.spaces(), now.Add(-tooLate)}, args...)...).Scan(&late)
	return late, err
}

// here returns which addresses of a device are for the workers of a lane, or nil if all are. It can have one at another site, too, and those here may
// not even get there.
func (d *desk) here(ctx context.Context, tx pgx.Tx, org, device string, l lane) (map[netip.Addr]bool, error) {
	if d == nil {
		return nil, nil
	}
	rows, _ := tx.Query(ctx, `SELECT b.ip, coalesce(`+scanSite("$4")+`, '') FROM bindings b JOIN devices v USING (org_id, device_id)
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.address_space_id = $3 AND b.closed_at IS NULL`, org, device, l.space, d.now)
	here := map[netip.Addr]bool{}
	var ip netip.Addr
	var site string
	if _, err := pgx.ForEachRow(rows, []any{&ip, &site}, func() error {
		at, _ := d.crew.laneOf(l.space, site, d.now)
		here[ip.Unmap()] = at == l
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: finding out at which site the addresses of a job are: %w", err)
	}
	return here, nil
}

// addressSite is an SQL expression: at which site the address of the binding b of the device v is, or NULL if nobody knows. That's the site of
// the smallest range that has it, or else that of an eye or a router that has seen it. If it can be several, the device's own page decides. What
// that says also counts for an address that nobody says anything about, if it's the only one: then it was about this one.
const addressSite = `coalesce(
	(SELECT r.site_id FROM ranges r WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip ORDER BY masklen(r.cidr) DESC, r.site_id = v.site_id DESC NULLS LAST, r.range_id LIMIT 1),
	(SELECT coalesce(i.site_id, y.site_id) FROM jsonb_array_elements(b.sources) o LEFT JOIN infrastructure_devices i ON i.org_id = b.org_id AND i.infrastructure_device_id = o ->> 'reporter'
		LEFT JOIN eyes y ON y.org_id = b.org_id AND y.eye_id = o ->> 'reporter' WHERE coalesce(i.site_id, y.site_id) IS NOT NULL
		ORDER BY coalesce(i.site_id, y.site_id) = v.site_id DESC NULLS LAST, 1 LIMIT 1),
	CASE WHEN NOT EXISTS (SELECT 1 FROM bindings z WHERE z.org_id = b.org_id AND z.device_id = b.device_id AND z.address_space_id = b.address_space_id AND z.closed_at IS NULL AND z.ip <> b.ip) THEN v.site_id END)`

// scanSite is addressSite for whoever scans that address. It's at no site if the site's own workers don't get in there, and one without sites does. If
// nobody knows its site, it can be that of a worker whose guard opens its network. See site_for_scans in the database.
func scanSite(now string) string {
	return `site_for_scans(b.org_id, b.address_space_id, ` + addressSite + `, b.ip, ` + now + `)`
}

// spot is an SQL query: at which site a device is in an address space, and by which of its addresses. That's where an address is that can be scanned, if
// it has any. With several, it's the one that its page says. Without an address, it's where the device was seen.
//
// never is what this installation never scans. Only the role results knows that, so the pages leave it out.
func spot(org, device, space string, never ...netip.Prefix) string {
	can := scannableBut(never)
	return `SELECT CASE WHEN a.known THEN a.site ELSE v.site_id END AS site, a.ip FROM devices v LEFT JOIN LATERAL (
		SELECT true AS known, e.site, b.ip FROM bindings b CROSS JOIN LATERAL (SELECT ` + addressSite + ` AS site) e
		WHERE b.org_id = v.org_id AND b.device_id = v.device_id AND b.address_space_id = ` + space + ` AND b.closed_at IS NULL
		ORDER BY CASE WHEN EXISTS (SELECT 1 FROM bindings z WHERE z.org_id = b.org_id AND z.device_id = b.device_id AND z.address_space_id = b.address_space_id AND z.closed_at IS NULL AND z.ip <> b.ip)
			THEN ` + can + ` END DESC, e.site = v.site_id DESC NULLS LAST, e.site NULLS LAST, b.ip LIMIT 1) a ON true WHERE v.org_id = ` + org + ` AND v.device_id = ` + device
}

// atSite is an SQL expression: at which site a device is for whoever scans it in an address space, or NULL. Everybody who asks where a device is has to
// use this. Without now, it says where the device is, whoever gets in there, which is only for showing it.
func atSite(org, device, space, now string, never ...netip.Prefix) string {
	site := `spot.site`
	if now != "" {
		site = `CASE WHEN spot.ip IS NULL THEN spot.site ELSE site_for_scans(` + org + `, ` + space + `, spot.site, spot.ip, ` + now + `) END`
	}
	return `(SELECT ` + site + ` FROM (` + spot(org, device, space, never...) + `) spot)`
}

// canBeScanned is an SQL condition: that a job may be about the address of the binding b. targets has the same.
var canBeScanned = `NOT b.contested AND b.generation > 0 AND NOT b.ip <<= '169.254.0.0/16' AND NOT b.ip <<= 'fe80::/10' AND ` + settled + ` AND ` + scannable + ` AND ` + invited + ` AND ` + wanted + `
	AND NOT EXISTS (SELECT 1 FROM exclusions n WHERE n.org_id = b.org_id AND (n.address_space_id IS NULL OR n.address_space_id = b.address_space_id) AND n.cidr >>= b.ip)`

// scannableBut is canBeScanned without what this installation never scans. That's one condition for the whole list, since it can have hundreds of
// entries: everything but the networks that are to be scanned.
func scannableBut(never []netip.Prefix) string {
	if len(never) == 0 {
		return canBeScanned
	}
	list := make([]string, len(never))
	for i, p := range never {
		list[i] = p.String()
	}
	return canBeScanned + ` AND NOT b.ip <<= ANY ('{` + strings.Join(list, ",") + `}'::cidr[])`
}

// keptOut is an SQL condition for the schedule's row s: that the firewall guards on the workers' hosts have kept them out, and it isn't its turn yet.
func keptOut(now string) string {
	return `s.refused_looks > 0 AND s.outcome = 'refused' AND s.due_at > ` + now + ` AND s.due_at <> 'infinity' AND s.finished_at >= s.issued_at AND s.refusals @> '[{"why": "guarded"}]'`
}

// lookAgain works out where the devices are that wait: their range can have got another site meanwhile, they another address, or a worker's guard other
// networks. There can be thousands, but only in a few hundred networks, so it asks once for each of those who scans there. Whoever was refused by
// workers that it isn't up to any more is due at once.
func (r *Results) lookAgain(ctx context.Context, tx pgx.Tx, org string) error {
	now := r.cfg.Now()
	workers, err := loadCrew(ctx, tx, org, now)
	if err != nil {
		return err
	}
	spaces, sites := workers.owned(now)
	if _, err := tx.Exec(ctx, `
		UPDATE enrichment_schedule s SET at_site = n.site, due_at = CASE WHEN n.turns THEN $2 ELSE s.due_at END, refused_looks = CASE WHEN n.turns THEN 0 ELSE s.refused_looks END FROM (
			WITH waits AS MATERIALIZED (
				SELECT w.device_id, w.address_space_id, coalesce(l.site, '') AS site, l.ip, network(set_masklen(l.ip, CASE family(l.ip) WHEN 4 THEN 24 ELSE 64 END)) AS net FROM (
					SELECT device_id, address_space_id FROM enrichment_schedule s WHERE org_id = $1 AND at_site IS NOT NULL AND (due_at <= $2 OR `+keptOut("$2")+`) UNION
					SELECT s.device_id, s.address_space_id FROM device_block_state b JOIN enrichment_schedule s USING (org_id, device_id, address_space_id)
					WHERE b.org_id = $1 AND b.manual_next_block IS NOT NULL AND b.round_at <= $2 AND s.at_site IS NOT NULL) w
				CROSS JOIN LATERAL (`+spot("$1", "w.device_id", "w.address_space_id", r.cfg.Never...)+`) l),
			nets AS MATERIALIZED (SELECT address_space_id, site, net, site_for_scans($1, address_space_id, site, net, $2) AS scans FROM waits WHERE net IS NOT NULL GROUP BY address_space_id, site, net)
			SELECT s.device_id, s.address_space_id, l.site, t.turns FROM waits w LEFT JOIN nets USING (address_space_id, site, net)
			JOIN enrichment_schedule s ON s.org_id = $1 AND s.device_id = w.device_id AND s.address_space_id = w.address_space_id
			CROSS JOIN LATERAL (SELECT coalesce(nets.scans, CASE WHEN w.ip IS NULL THEN w.site ELSE site_for_scans($1, w.address_space_id, w.site, w.ip, $2) END, '') AS site OFFSET 0) l
			CROSS JOIN LATERAL (SELECT `+keptOut("$2")+` AND EXISTS (SELECT 1 FROM enrichment_jobs j WHERE j.org_id = $1 AND j.job_id = s.job_id
				AND coalesce(j.for_site_id, '') <> CASE WHEN (s.address_space_id, l.site) IN (SELECT * FROM unnest($3::text[], $4::text[])) THEN l.site ELSE '' END) AS turns) t
			WHERE s.at_site <> l.site OR t.turns FOR UPDATE OF s SKIP LOCKED) n
		WHERE s.org_id = $1 AND s.device_id = n.device_id AND s.address_space_id = n.address_space_id`, org, now, spaces, sites); err != nil {
		return fmt.Errorf("results: looking again where the devices are that wait: %w", err)
	}
	return nil
}

// recall takes back the jobs that nobody will get any more, because the workers that could have got other sites, or were shut out, or haven't been
// heard for an hour. Also those of devices whose addresses are all somewhere else by now. Their devices are due again as soon as whoever may still be at it has heard of that. It's no look, and nobody's cancelling.
func (r *Results) recall(ctx context.Context, tx pgx.Tx, org string) error {
	now := r.cfg.Now()
	if err := lockIssuing(ctx, tx, org); err != nil {
		return err
	}
	list, err := loadCrew(ctx, tx, org, now)
	if err != nil {
		return err
	}
	const waits = `j.org_id = $1 AND j.finished_at IS NULL AND j.cancelled_at IS NULL AND coalesce(j.lost_at, j.start_before) > $2`
	bySite := list.bySite()
	// Where each of the device's addresses is that a job can be about, and not only where the device is: one with addresses at two sites goes to and fro with whoever has seen it
	// last, and would lose its job each time. For the same reason, whatever could be at several sites stays at the one that has the job.
	// A job without a site doesn't say which of them that was, so there it's all that have the same smallest range.
	rows, _ := tx.Query(ctx, `SELECT j.job_id, j.address_space_id, coalesce(j.for_site_id, ''), CASE WHEN $3 THEN ARRAY(
			SELECT DISTINCT unnest(coalesce(`+scanSite("$2")+`, '') || CASE WHEN j.for_site_id IS NULL THEN ARRAY(
				SELECT r.site_id FROM ranges r WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip
					AND masklen(r.cidr) = (SELECT max(masklen(m.cidr)) FROM ranges m WHERE m.org_id = b.org_id AND m.address_space_id = b.address_space_id AND m.cidr >>= b.ip)) ELSE '{}'::text[] END)
			FROM bindings b CROSS JOIN LATERAL (SELECT coalesce(j.for_site_id, d.site_id) AS site_id) v
			WHERE b.org_id = j.org_id AND b.device_id = j.device_id AND b.address_space_id = j.address_space_id AND b.closed_at IS NULL AND `+scannableBut(r.cfg.Never)+`) ELSE '{}' END
		FROM enrichment_jobs j JOIN devices d ON d.org_id = j.org_id AND d.device_id = j.device_id WHERE `+waits, org, now, bySite)
	var jobs []string
	var job string
	var l lane
	var at []string
	if _, err := pgx.ForEachRow(rows, []any{&job, &l.space, &l.site, &at}, func() error {
		gone := !list.serves(l, now) && (l.site != "" || bySite)
		// Its range has got another site since, or its site workers of its own. Then whoever has the job could be at the wrong one.
		gone = gone || len(at) > 0 && !slices.ContainsFunc(at, func(site string) bool {
			is, _ := list.laneOf(l.space, site, now)
			return is == l
		})
		if gone {
			jobs = append(jobs, job)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("results: looking for jobs that nobody will get: %w", err)
	}
	if len(jobs) == 0 {
		return nil
	}
	// The rows in the order in which everybody takes them, jobs before the schedule.
	for _, sql := range []string{
		`SELECT FROM enrichment_jobs j WHERE ` + waits + ` AND j.job_id = ANY ($3) ORDER BY j.job_id COLLATE "C" FOR UPDATE`,
		`SELECT FROM enrichment_schedule s WHERE $2::timestamptz IS NOT NULL AND org_id = $1 AND job_id = ANY ($3) ORDER BY device_id COLLATE "C", address_space_id COLLATE "C" FOR UPDATE`,
	} {
		if _, err := tx.Exec(ctx, sql, org, now, jobs); err != nil {
			return fmt.Errorf("results: locking the jobs that nobody will get: %w", err)
		}
	}
	// By then, a worker has asked what's cancelled, or doesn't connect to anything any more.
	if _, err := tx.Exec(ctx, `
		WITH gone AS (UPDATE enrichment_jobs j SET cancelled_at = $2, recalled = true, lost_at = $4
			WHERE `+waits+` AND j.job_id = ANY ($3) RETURNING j.job_id, j.device_id, j.address_space_id, j.block_only)
		UPDATE enrichment_schedule s SET due_at = $4, asked_at = CASE WHEN g.block_only OR s.asked_at > s.issued_at THEN s.asked_at ELSE greatest(s.issued_at + interval '1 microsecond', $2) END
		FROM gone g WHERE s.org_id = $1 AND s.device_id = g.device_id AND s.address_space_id = g.address_space_id AND s.job_id = g.job_id`,
		org, now, jobs, now.Add(live)); err != nil {
		return fmt.Errorf("results: taking back jobs that nobody will get: %w", err)
	}
	return nil
}
