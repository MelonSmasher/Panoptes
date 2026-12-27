package results

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// Workers that do several sites share their places between them. Without that, everything went by how long it had been due, and a new site with
// a thousand devices kept all others waiting until it was through.
//
// A free place goes to the site that has the fewest jobs out. So one whose scans take long gets fewer, and one that has nobody due leaves its
// share to the others. If that's the same, such as with a worker that has one place, it goes to the one whose jobs have taken the least time (see
// standings). What a person has asked for comes before all of that. Which site a device is at goes by its page.

const (
	// closedAfter is how many jobs in a row have to come back refused until a network counts as one that nobody gets into. They come back at once, and
	// so its site would always have the fewest out. Then its devices get what's left, and one of them has its turn every closedFor. The site's
	// other networks go on as ever.
	closedAfter = 5
	closedFor   = 2 * time.Minute
	// refusedWithin is how far back those count.
	refusedWithin = 8 * time.Hour
)

// turn is how it stands with one site.
type turn struct {
	out int
	// used is how long its jobs have had places, as standings counts it, and last when it got the last one.
	used time.Duration
	last time.Time
	// since is how many jobs it has got since the last one that went by age.
	since int
}

// turn returns how it stands with a site. If there's only one, that's how it stands with all of them.
func (o *out) turn(site string) *turn {
	if o.sites == nil {
		o.sites = map[string]*turn{site: {since: o.since}}
	}
	if o.sites[site] == nil {
		o.sites[site] = &turn{}
	}
	return o.sites[site]
}

func (o out) clone() out {
	o.at = maps.Clone(o.at)
	sites := map[string]*turn{}
	for site, t := range o.sites {
		c := *t
		sites[site] = &c
	}
	if o.sites != nil {
		o.sites = sites
	}
	return o
}

// candidate is who's next at a site.
type candidate struct {
	due
	turn *turn
	// asked says that a person is waiting for it.
	asked bool
}

// before reports whether this one's site has its turn before the other's.
func (a *candidate) before(b *candidate) bool {
	last := func(yes bool) int {
		if yes {
			return 1
		}
		return 0
	}
	return cmp.Or(last(!a.asked)-last(!b.asked), cmp.Compare(a.turn.out, b.turn.out), cmp.Compare(a.turn.used, b.turn.used),
		a.turn.last.Compare(b.turn.last), a.dueAt.Compare(b.dueAt), cmp.Compare(a.site, b.site)) < 0
}

// longestJob is how long a job can be out. Whatever was issued before that has ended, or is lost. It can wait for its worker, a device with many
// addresses can take as long as any job may, and a block that comes with it has a time limit of its own. By default, that's 13 and a half hours.
func (r *Results) longestJob() time.Duration {
	return r.cfg.StartWithin + 2*contract.MaxTimeLimit + lostAfter
}

// countedFor is how far back the time goes that jobs have taken. If that weren't several times as long as a job, a site with very long ones would get
// more than its share for good: by the time that the other one has had as much, its last job would be forgotten.
func (r *Results) countedFor() time.Duration { return 4 * r.longestJob() }

// share finds out how it stands with the sites that somebody waits at, if there's more than one. since is when that began at each.
func (r *Results) share(ctx context.Context, tx pgx.Tx, org string, c *circle, o *out, since map[string]time.Time, now time.Time) error {
	if len(since) < 2 {
		return nil
	}
	spaces, own := split(c.lanes)
	rows, _ := tx.Query(ctx, `
		SELECT coalesce(j.turn_site, d.site_id, ''), coalesce(j.waited_since, j.issued_at), j.issued_at, least(coalesce(j.finished_at, j.lost_at, j.start_before), $4),
			j.finished_at IS NULL AND coalesce(j.lost_at, j.start_before) > $4, j.by_age, coalesce(j.outcome = 'refused' AND j.cancelled_at IS NULL, false)
		FROM enrichment_jobs j LEFT JOIN devices d ON j.turn_site IS NULL AND d.org_id = j.org_id AND d.device_id = j.device_id -- it's from the version before, which can still be running
		WHERE j.org_id = $1 AND (j.address_space_id, coalesce(j.for_site_id, '')) IN (SELECT * FROM unnest($2::text[], $3::text[])) AND coalesce(j.turn_site, d.site_id, '') = ANY ($5)
			AND j.issued_at > $6 AND coalesce(j.finished_at, j.lost_at, j.start_before) > $7`, org, spaces, own, now, slices.Collect(maps.Keys(since)), now.Add(-r.countedFor()-r.longestJob()), now.Add(-r.countedFor()))
	jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (j pastJob, err error) {
		return j, row.Scan(&j.site, &j.waited, &j.issued, &j.ended, &j.out, &j.byAge, &j.refused)
	})
	if err != nil {
		return fmt.Errorf("finding out which site has its turn: %w", err)
	}
	o.sites = standings(jobs, since, now, r.countedFor())
	return nil
}

// pastJob is a job that has ended, or is out: then ended is now.
type pastJob struct {
	site                  string
	waited, issued, ended time.Time
	out, byAge, refused   bool
}

// taken is how long a job had its place between two times.
func (j *pastJob) taken(from, to time.Time) time.Duration {
	if j.issued.After(from) {
		from = j.issued
	}
	if j.ended.Before(to) {
		to = j.ended
	}
	return max(0, to.Sub(from))
}

// standings says how it stands with each site. since is when the one that has been waiting there for the longest time began to, and countedFor how far
// back the jobs go.
//
// Each has a count of the time that its jobs have taken, for as long as somebody has been waiting there without a break. One that begins to wait
// starts where the one with the smallest count is by then: it has nothing to catch up on, and the others keep what they're owed. So whoever
// else comes and goes, two sites that go on waiting get the same time.
func standings(jobs []pastJob, since map[string]time.Time, now time.Time, countedFor time.Duration) map[string]*turn {
	of := map[string][]pastJob{}
	for _, j := range jobs {
		of[j.site] = append(of[j.site], j)
	}
	type counted struct {
		site string
		from time.Time
		at   time.Duration // the count then
		jobs []pastJob
	}
	var list []counted
	turns := map[string]*turn{}
	for site, at := range since {
		mine := of[site]
		t := &turn{}
		slices.SortFunc(mine, func(a, b pastJob) int { return b.issued.Compare(a.issued) })
		aged := false
		for _, j := range mine {
			if j.out {
				t.out++
			}
			if aged = aged || j.byAge; !aged {
				t.since++
			}
			t.last = later(t.last, j.issued)
		}
		turns[site] = t
		// Somebody was waiting, or had a job, right before that too.
		slices.SortFunc(mine, func(a, b pastJob) int { return b.ended.Compare(a.ended) })
		from := at
		for _, j := range mine {
			if !j.refused && !j.ended.Before(from) && j.waited.Before(from) {
				from = j.waited
			}
		}
		from = later(later(from, comeBack(mine)), now.Add(-countedFor))
		list = append(list, counted{site: site, from: from, jobs: mine})
	}
	slices.SortFunc(list, func(a, b counted) int { return cmp.Or(a.from.Compare(b.from), cmp.Compare(a.site, b.site)) })
	count := func(c *counted, to time.Time) time.Duration {
		sum := c.at
		for i := range c.jobs {
			sum += c.jobs[i].taken(c.from, to)
		}
		return sum
	}
	for i := range list {
		for k := range i {
			if n := count(&list[k], list[i].from); k == 0 || n < list[i].at {
				list[i].at = n
			}
		}
		turns[list[i].site].used = count(&list[i], now)
	}
	return turns
}

// comeBack returns until when nobody got into any network of a site, or zero. Its devices were due all that time, but it wasn't its turn that they
// were waiting for. The jobs come with the last one that ended first.
func comeBack(jobs []pastJob) time.Time {
	for i := 0; i < len(jobs); i++ {
		n := i
		for n < len(jobs) && jobs[n].refused {
			n++
		}
		if n-i >= closedAfter {
			first, last := jobs[n-1].issued, jobs[i].ended
			if !slices.ContainsFunc(jobs, func(j pastJob) bool { return !j.refused && j.issued.Before(last) && j.ended.After(first) }) {
				return last
			}
		}
		i = max(i, n-1)
	}
	return time.Time{}
}

// closedNetwork is one that nobody has got into lately.
type closedNetwork struct {
	space   string
	network netip.Prefix
	// waits says that somebody has just tried. If not, it's time for the next try.
	waits bool
	// but are the smaller ranges in it, which are networks of their own.
	but []netip.Prefix
}

// closedNetworks returns those that these workers don't get into. Mostly, there's none, and that takes one look at an index.
func (r *Results) closedNetworks(ctx context.Context, tx pgx.Tx, org string, c *circle, now time.Time) ([]closedNetwork, error) {
	spaces, own := split(c.lanes)
	const ours = `(j.address_space_id, coalesce(j.for_site_id, '')) IN (SELECT * FROM unnest($2::text[], $3::text[]))`
	rows, _ := tx.Query(ctx, `
		WITH n AS MATERIALIZED (SELECT j.address_space_id, j.network FROM enrichment_jobs j WHERE j.org_id = $1 AND j.outcome = 'refused' AND j.finished_at > $5 AND j.network IS NOT NULL AND `+ours+`
			GROUP BY 1, 2 HAVING count(*) >= $4)
		SELECT n.address_space_id, n.network, l.last > $6 OR EXISTS (SELECT 1 FROM enrichment_jobs j WHERE j.org_id = $1 AND j.address_space_id = n.address_space_id AND j.network = n.network
				AND j.finished_at IS NULL AND coalesce(j.lost_at, j.start_before) > $7 AND j.issued_at > $8 AND `+ours+`),
			ARRAY(SELECT r.cidr FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = n.address_space_id AND r.cidr << n.network)
		FROM n CROSS JOIN LATERAL (SELECT count(*) FILTER (WHERE outcome = 'refused') AS refused, max(finished_at) AS last FROM (
			SELECT j.outcome, j.finished_at FROM enrichment_jobs j WHERE j.org_id = $1 AND j.address_space_id = n.address_space_id AND j.network = n.network AND j.finished_at IS NOT NULL
				AND j.outcome IS NOT NULL AND j.cancelled_at IS NULL AND `+ours+` ORDER BY j.finished_at DESC LIMIT $4) x) l
		WHERE l.refused >= $4`, org, spaces, own, closedAfter, now.Add(-refusedWithin), now.Add(-closedFor), now, now.Add(-r.longestJob()))
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n closedNetwork, err error) {
		return n, row.Scan(&n.space, &n.network, &n.waits, &n.but)
	})
	if err != nil {
		return nil, fmt.Errorf("looking for networks that nobody gets into: %w", err)
	}
	return list, nil
}

// waiting are devices that are due.
type waiting struct {
	// lists are what choose wants.
	lists [3][]due
	// since is when the one that has been waiting for the longest time at each site began to.
	since map[string]time.Time
}

func (w *waiting) n() int { return len(w.lists[0]) + len(w.lists[1]) }

func (w *waiting) at(site string, since time.Time) {
	if at, ok := w.since[site]; !ok || since.Before(at) {
		w.since[site] = since
	}
}

// dueBySite returns the devices that are due on some lanes: the first few of each site, and of those there in networks that nobody gets into. onlyFirst
// leaves out all but those that go first. Mostly, there's no place for others, and thousands of them can be due.
func (r *Results) dueBySite(ctx context.Context, tx pgx.Tx, org string, lanes []lane, at *desk, most int, onlyFirst bool, closed []closedNetwork, without map[schedKey]bool, now time.Time) (*waiting, error) {
	spaces, _ := split(lanes)
	args := []any{org, spaces, now, most}
	arg := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	but, lineArgs := at.inLine(lanes, len(args)+1)
	args = append(args, lineArgs...)
	if onlyFirst {
		but += ` AND s.goes_first`
	}
	if len(without) > 0 {
		var devices, in []string
		for k := range without {
			devices, in = append(devices, k.device), append(in, k.space)
		}
		but += ` AND (s.device_id, s.address_space_id) NOT IN (SELECT * FROM unnest(` + arg(devices) + `::text[], ` + arg(in) + `::text[]))`
	}
	// Which network a device is in goes by its first address, as in firstNetwork. It would take long to ask that for all of them, so this looks at the
	// addresses in those networks.
	shut, network, join := `false`, `NULL::cidr`, ``
	with := ``
	if len(closed) > 0 {
		var in, holesIn []string
		var networks, holes []netip.Prefix
		var waits []bool
		for _, n := range closed {
			in, networks, waits = append(in, n.space), append(networks, n.network), append(waits, n.waits)
			for _, h := range n.but {
				holesIn, holes = append(holesIn, n.space), append(holes, h)
			}
		}
		with = `closed AS MATERIALIZED (SELECT b.device_id, b.address_space_id, c.network, c.waits FROM unnest(` + arg(in) + `::text[], ` + arg(networks) + `::cidr[], ` + arg(waits) + `::boolean[]) AS c (space, network, waits)
				JOIN bindings b ON b.org_id = $1 AND b.address_space_id = c.space AND b.closed_at IS NULL AND b.ip BETWEEN host(c.network)::inet AND host(broadcast(c.network))::inet
			WHERE NOT EXISTS (SELECT 1 FROM unnest(` + arg(append([]string{}, holesIn...)) + `::text[], ` + arg(append([]netip.Prefix{}, holes...)) + `::cidr[]) AS h (space, network) WHERE h.space = c.space AND h.network << c.network AND h.network >>= b.ip)
				AND NOT EXISTS (SELECT 1 FROM bindings f WHERE f.org_id = $1 AND f.device_id = b.device_id AND f.address_space_id = b.address_space_id AND f.closed_at IS NULL
					AND (family(f.ip), f.opened_at, f.ip) < (family(b.ip), b.opened_at, b.ip))), `
		join, network = ` LEFT JOIN closed c USING (device_id, address_space_id)`, `c.network`
		// One of them has its turn if nobody has tried for a while, and so does whoever a person is waiting for.
		shut = `c.network IS NOT NULL AND s.reason <> 'requested' AND (c.waits OR row_number() OVER (PARTITION BY s.address_space_id, c.network ORDER BY s.reason = 'requested' DESC, s.due_at, s.device_id) > 1)`
	}
	rows, _ := tx.Query(ctx, `
		WITH `+with+`waits AS (
			SELECT s.device_id, s.address_space_id, s.at_site, s.reason, s.due_at, coalesce(s.goes_first, false) AS first, coalesce(d.site_id, '') AS site, `+shut+` AS shut, `+network+` AS network
			FROM enrichment_schedule s LEFT JOIN devices d USING (org_id, device_id)`+join+` WHERE s.org_id = $1 AND s.address_space_id = ANY ($2) AND s.due_at <= $3 AND `+but+`),
		ranked AS (SELECT *, row_number() OVER (PARTITION BY site, first, shut ORDER BY CASE WHEN reason = 'requested' THEN 0 WHEN reason = 'address_changed' AND NOT first THEN 1 ELSE 2 END, due_at, device_id, address_space_id) AS turn,
			row_number() OVER (PARTITION BY site, first, shut ORDER BY due_at, device_id, address_space_id) AS age FROM waits)
		SELECT device_id, address_space_id, at_site, reason, due_at, first, site, shut, turn, age FROM ranked WHERE turn <= $4 OR NOT first AND age <= $4 OR age = 1`, args...)
	type ranked struct {
		due
		turn, age int
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (d ranked, err error) {
		var site *string
		err = row.Scan(&d.device, &d.space, &site, &d.reason, &d.dueAt, &d.first, &d.site, &d.shut, &d.turn, &d.age)
		d.lane = at.laneOf(d.space, site)
		return d, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking for devices that are due: %w", err)
	}
	w := &waiting{since: map[string]time.Time{}}
	for _, d := range list {
		if !d.shut {
			w.at(d.site, d.dueAt)
		}
	}
	for _, d := range list {
		if d.shut { // where that's all there is, nobody waits for their turn
			w.at(d.site, now)
		}
	}
	take := func(i int, first bool, rank func(ranked) int) {
		var some []ranked
		for _, d := range list {
			if d.first == first && rank(d) <= most {
				some = append(some, d)
			}
		}
		slices.SortFunc(some, func(a, b ranked) int { return cmp.Or(cmp.Compare(a.site, b.site), cmp.Compare(rank(a), rank(b))) })
		for _, d := range some {
			w.lists[i] = append(w.lists[i], d.due)
		}
	}
	take(0, true, func(d ranked) int { return d.turn })
	take(1, false, func(d ranked) int { return d.turn })
	take(2, false, func(d ranked) int { return d.age })
	return w, nil
}

// hold locks the lines of the schedule of some devices, and returns what they say. It leaves out whoever isn't due any more, and whoever somebody
// else has right now.
func (r *Results) hold(ctx context.Context, tx pgx.Tx, org string, list []due, now time.Time) (map[schedKey]due, error) {
	var devices, spaces []string
	for _, d := range list {
		devices, spaces = append(devices, d.device), append(spaces, d.space)
	}
	rows, _ := tx.Query(ctx, `
		SELECT s.device_id, s.address_space_id, s.reason, coalesce(e.profile, 'default'), coalesce(e.off, false), coalesce(s.goes_first, false),
			(SELECT j.cancelled_at + coalesce(e.every, $5) FROM enrichment_jobs j WHERE j.org_id = s.org_id AND j.job_id = s.job_id AND j.finished_at IS NULL AND NOT j.block_only AND (s.asked_at > s.issued_at) IS NOT TRUE),
			coalesce(`+issued+` AND (s.asked_at > s.issued_at) IS NOT TRUE, false), (`+firstNetwork("$1", "s.address_space_id", "s.device_id")+`)
		FROM enrichment_schedule s LEFT JOIN enrichment_choices e USING (org_id, device_id)
		WHERE s.org_id = $1 AND (s.device_id, s.address_space_id) IN (SELECT * FROM unnest($2::text[], $3::text[])) AND s.due_at <= $4 FOR UPDATE OF s SKIP LOCKED`, org, devices, spaces, now, r.cfg.Every)
	held := map[schedKey]due{}
	var d due
	if _, err := pgx.ForEachRow(rows, []any{&d.device, &d.space, &d.reason, &d.profile, &d.off, &d.first, &d.cancelled, &d.lost, &d.network}, func() error {
		held[d.key()] = d
		return nil
	}); err != nil {
		return nil, fmt.Errorf("locking devices that are due: %w", err)
	}
	return held, nil
}

// pick chooses who's next, and locks their lines of the schedule. Mostly, that's all there is to it. If somebody else has one of them, or it's not
// due any more, again returns who's due without those. The last time, it returns many of them, and this locks all of those and chooses then.
func (r *Results) pick(ctx context.Context, tx pgx.Tx, org string, c *circle, o *out, w *waiting, again func(without map[schedKey]bool, many bool) (*waiting, error), now time.Time) ([]due, error) {
	busy := map[schedKey]bool{}
	for tries := 1; ; tries++ {
		after := o.clone()
		list := c.choose(&after, w.lists[0], w.lists[1], w.lists[2])
		if len(list) == 0 {
			return nil, nil
		}
		lock := list
		if tries == holdTries {
			lock = slices.Concat(w.lists[0], w.lists[1], w.lists[2])
		}
		held, err := r.hold(ctx, tx, org, lock, now)
		if err != nil {
			return nil, err
		}
		missing := false
		for _, d := range lock {
			if _, ok := held[d.key()]; !ok {
				busy[d.key()], missing = true, true
			}
		}
		if missing && tries < holdTries {
			if w, err = again(busy, tries+1 == holdTries); err != nil {
				return nil, err
			}
			continue
		}
		if missing {
			lists := w.lists
			for i := range lists {
				lists[i] = slices.DeleteFunc(slices.Clone(lists[i]), func(d due) bool { return busy[d.key()] })
			}
			after = o.clone()
			list = c.choose(&after, lists[0], lists[1], lists[2])
		}
		for i, d := range list {
			h := held[d.key()]
			h.lane, h.site, h.dueAt, h.byAge = d.lane, d.site, d.dueAt, d.byAge
			list[i] = h
		}
		*o = after
		return list, nil
	}
}

// holdTries is how often pick tries, and holdMany how many it locks at each site the last time.
const holdTries, holdMany = 4, 100
