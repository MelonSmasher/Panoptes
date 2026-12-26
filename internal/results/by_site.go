package results

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// scannedWithin is how far back SiteScans looks.
const scannedWithin = 24 * time.Hour

// SiteScans is how it stands with the scans of the devices at one site. Which site that is goes by the device, as its page has it.
type SiteScans struct {
	// SiteID is empty for devices at no site.
	SiteID, SiteName string
	// Devices are those that are scanned at all, Scanned those that were in the last 24 hours, Waiting those whose turn it is, and Underway
	// those that a worker has, or is about to get.
	Devices, Scanned, Waiting, Underway int
	// WaitingSince is when it was the turn of the one that waits the longest. Zero: none does.
	WaitingSince time.Time
	ByWorker     []WorkerScans
	// InCharge are the workers that get the devices of the site now, and Own says whether they're only for some sites, and this is one. If
	// OwnSilentSince is set, Own is about where those are missing.
	InCharge []string
	Own      bool
	// OwnSilentSince is when the last one of the site's own workers was heard, if it has any and none is there. After an hour, workers
	// without sites take over.
	OwnSilentSince time.Time
	// StandIn: none of those is there, and there's a worker without sites that could do it, in every address space where they're missing.
	StandIn bool
	// NobodyIn are the address spaces where the site has devices, and nobody scans them.
	NobodyIn []string
}

// WorkerScans is how many devices of a site a worker has scanned in the last 24 hours.
type WorkerScans struct {
	WorkerID string
	Devices  int
}

// ScansBySite returns that for each site by name, and at the end for devices at no site, if there are any.
func ScansBySite(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) ([]SiteScans, error) {
	fail := func(err error) ([]SiteScans, error) {
		return nil, fmt.Errorf("results: finding out how far the scans are at each site: %w", err)
	}
	// Somebody can have cancelled one before it found anything, or it was refused. One that was taken back comes again soon, unless everything had been done by then.
	const did = `j.org_id = $1 AND j.finished_at > $2::timestamptz AND j.outcome IN ('complete', 'cut_short') AND (NOT j.recalled OR j.outcome = 'complete')`
	rows, _ := q.Query(ctx, `
		WITH mine AS MATERIALIZED (
			SELECT s.device_id, d.site_id, array_agg(s.address_space_id) AS spaces,
				bool_or(`+running+`) AS underway, min(s.due_at) FILTER (WHERE s.due_at <= $3 AND NOT `+running+`) AS waits
			FROM enrichment_schedule s JOIN devices d USING (org_id, device_id) LEFT JOIN enrichment_choices e USING (org_id, device_id)
			WHERE s.org_id = $1 AND s.due_at <> 'infinity' AND d.status NOT IN ('merged', 'retired') AND NOT coalesce(e.off, false)
			GROUP BY s.device_id, d.site_id),
		done AS (SELECT DISTINCT j.device_id FROM enrichment_jobs j WHERE `+did+`),
		by_site AS (
			SELECT m.site_id, count(*) AS devices, count(o.device_id) AS scanned, count(*) FILTER (WHERE m.waits IS NOT NULL AND NOT m.underway) AS waiting, count(*) FILTER (WHERE m.underway) AS underway,
				min(m.waits) FILTER (WHERE NOT m.underway) AS since
			FROM mine m LEFT JOIN done o USING (device_id) GROUP BY m.site_id)
		SELECT coalesce(x.site_id, ''), coalesce(x.name, ''), coalesce(b.devices, 0), coalesce(b.scanned, 0), coalesce(b.waiting, 0), coalesce(b.underway, 0), b.since,
			ARRAY(SELECT p FROM mine m CROSS JOIN unnest(m.spaces) p WHERE m.site_id IS NOT DISTINCT FROM x.site_id UNION SELECT x.space WHERE b.devices IS NULL ORDER BY 1)
		FROM (SELECT site_id, name, address_space_id AS space FROM sites WHERE org_id = $1 UNION ALL SELECT NULL, NULL, NULL WHERE EXISTS (SELECT 1 FROM by_site WHERE site_id IS NULL)) x
		LEFT JOIN by_site b ON b.site_id IS NOT DISTINCT FROM x.site_id ORDER BY x.site_id IS NULL, lower(x.name), x.site_id`, org, now.Add(-scannedWithin), now)
	var spaces [][]string
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s SiteScans, err error) {
		var since *time.Time
		var in []string
		err = row.Scan(&s.SiteID, &s.SiteName, &s.Devices, &s.Scanned, &s.Waiting, &s.Underway, &since, &in)
		if since != nil {
			s.WaitingSince = *since
		}
		spaces = append(spaces, in)
		return s, err
	})
	if err != nil {
		return fail(err)
	}
	rows, _ = q.Query(ctx, `
		SELECT coalesce(d.site_id, ''), j.worker_id, count(DISTINCT j.device_id) FROM enrichment_jobs j JOIN devices d USING (org_id, device_id)
		WHERE `+did+` AND j.worker_id IS NOT NULL AND d.status NOT IN ('merged', 'retired') AND NOT EXISTS (SELECT 1 FROM enrichment_choices e WHERE e.org_id = $1 AND e.device_id = j.device_id AND e.off)
			AND EXISTS (SELECT 1 FROM enrichment_schedule s WHERE s.org_id = $1 AND s.device_id = j.device_id AND s.due_at <> 'infinity') GROUP BY 1, 2 ORDER BY 1, 3 DESC, 2`, org, now.Add(-scannedWithin))
	var site string
	var by WorkerScans
	if _, err := pgx.ForEachRow(rows, []any{&site, &by.WorkerID, &by.Devices}, func() error {
		if i := slices.IndexFunc(list, func(s SiteScans) bool { return s.SiteID == site }); i >= 0 {
			list[i].ByWorker = append(list[i].ByWorker, by)
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	workers, err := loadCrew(ctx, q, string(org), now)
	if err != nil {
		return fail(err)
	}
	who, err := whoScans(ctx, q, org, now)
	if err != nil {
		return fail(err)
	}
	for i := range list {
		list[i].inCharge(workers, spaces[i], who, now)
	}
	return list, nil
}

// whoScans returns a function that says which workers scan in an address space at a site. It asks the database, whose word on that counts everywhere.
func whoScans(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) (func(space, site string) []string, error) {
	// At all sites that nobody is for, it's the same ones as at none.
	rows, _ := q.Query(ctx, `
		SELECT a.space, coalesce(s.site, ''), ARRAY(SELECT x.worker_id FROM scan_workers($1, a.space, s.site, $2) x ORDER BY 1)
		FROM (SELECT DISTINCT address_space_id AS space FROM worker_address_spaces WHERE org_id = $1) a
			CROSS JOIN (SELECT DISTINCT site_id AS site FROM worker_sites WHERE org_id = $1 UNION ALL SELECT NULL) s`, org, now)
	by := map[lane][]string{}
	var l lane
	var list []string
	if _, err := pgx.ForEachRow(rows, []any{&l.space, &l.site, &list}, func() error {
		by[l] = slices.Clone(list)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("results: finding out who scans where: %w", err)
	}
	return func(space, site string) []string {
		if list, ok := by[lane{space, site}]; ok {
			return list
		}
		return by[lane{space: space}]
	}, nil
}

// InCharge returns a function that says which workers scan in an address space at a site.
func InCharge(ctx context.Context, q db.Querier, org identity.OrgID, now time.Time) (func(space, site string) []string, error) {
	return whoScans(ctx, q, org, now)
}

// inCharge says who scans at a site, in all of these address spaces together.
func (s *SiteScans) inCharge(c crew, spaces []string, who func(space, site string) []string, now time.Time) {
	s.Own, s.StandIn = true, true
	away := false // in one of the address spaces, none of the site's own is there
	for _, space := range spaces {
		list := who(space, s.SiteID)
		if len(list) == 0 {
			s.NobodyIn = append(s.NobodyIn, space)
		}
		s.InCharge = append(s.InCharge, list...)
		own, there, others := false, false, false
		var heard time.Time
		for _, m := range c {
			switch {
			case !slices.Contains(m.spaces, space):
			case len(m.sites) == 0:
				others = others || m.places > 0 && !m.ignores
			case s.SiteID != "" && slices.Contains(m.sites, s.SiteID):
				own, there = true, there || m.places > 0
				if !m.silent && m.heard.After(heard) {
					heard = m.heard
				}
			}
		}
		theirs := !slices.ContainsFunc(c, func(m member) bool { return slices.Contains(list, m.id) && !slices.Contains(m.sites, s.SiteID) })
		if !own || there || heard.IsZero() || heard.After(now.Add(-live)) { // the last of these waits for its host's firewall guard
			if !away {
				s.Own = s.Own && theirs
			}
			continue
		}
		// What's to say is about where they're away, and not about the other address spaces.
		if !away {
			s.Own, away = true, true
		}
		s.Own, s.StandIn = s.Own && theirs, s.StandIn && others
		if heard.After(s.OwnSilentSince) {
			s.OwnSilentSince = heard
		}
	}
	s.StandIn = s.StandIn && away
	slices.Sort(s.InCharge)
	s.InCharge = slices.Compact(s.InCharge)
	s.Own = s.Own && len(s.InCharge) > 0
}
