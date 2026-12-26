package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// giveSitesEvery is how often this looks for new workers that only get to one site. A worker says where it gets to with its first word, so it has
// its site by the second one.
const giveSitesEvery = 5 * time.Second

// places are the networks of an organization, and at which site each is.
type places struct {
	ranges []siteRange
	sites  map[string]*apiv1.Named
	// at are the sites that each address space has.
	at map[string][]string
}

type siteRange struct {
	space, site string
	cidr        netip.Prefix
}

func loadPlaces(ctx context.Context, q db.Querier, orgID string) (*places, error) {
	p := &places{sites: map[string]*apiv1.Named{}, at: map[string][]string{}}
	rows, _ := q.Query(ctx, `SELECT s.site_id, s.name, s.address_space_id, NULL::cidr FROM sites s WHERE s.org_id = $1
		UNION ALL SELECT r.site_id, s.name, r.address_space_id, r.cidr FROM ranges r JOIN sites s USING (org_id, site_id) WHERE r.org_id = $1`, orgID)
	var site, name, space string
	var cidr *netip.Prefix
	if _, err := pgx.ForEachRow(rows, []any{&site, &name, &space, &cidr}, func() error {
		p.sites[site] = &apiv1.Named{Id: site, Name: name}
		if !slices.Contains(p.at[space], site) {
			p.at[space] = append(p.at[space], site)
		}
		if cidr != nil {
			p.ranges = append(p.ranges, siteRange{space, site, *cidr})
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which networks are at which site: %w", err)
	}
	return p, nil
}

// only returns the site that a worker for these address spaces gets into, if it's the only one, and there are others. In doubt, there's none: each
// of its networks has to be within a range, so that nobody takes a network for one of that site just because it hasn't been entered yet.
func (p *places) only(g *guardReach, spaces []string) *apiv1.Named {
	if g == nil || !g.Only {
		return nil
	}
	var sites []string
	for _, space := range spaces {
		sites = append(sites, p.at[space]...)
	}
	slices.Sort(sites)
	if len(slices.Compact(sites)) < 2 {
		return nil
	}
	found := ""
	for _, open := range g.Open {
		within := false
		for _, r := range p.ranges {
			if !slices.Contains(spaces, r.space) || !r.cidr.Overlaps(open.Network) {
				continue
			}
			if found != "" && found != r.site {
				return nil
			}
			found, within = r.site, within || r.cidr.Bits() <= open.Network.Bits()
		}
		// Every interface has IPv6 networks as well, and hardly anybody enters those.
		if !within && !open.Network.Addr().Unmap().Is6() {
			return nil
		}
	}
	return p.sites[found]
}

// noteReach says which workers only get into networks at one site, of those that have none, and of those that have theirs because of that. reach is
// what each said about its guard.
func noteReach(ctx context.Context, q db.Querier, orgID string, workers []*apiv1.Worker, reach map[string][]byte) error {
	var known *places
	for _, w := range workers {
		raw := reach[w.GetWorkerId()]
		if raw == nil || (len(w.GetSites()) > 0 && !w.GetSiteByItself()) || w.GetState() != apiv1.WorkerState_WORKER_STATE_ONLINE {
			continue
		}
		g := &guardReach{}
		if err := json.Unmarshal(raw, g); err != nil {
			return fmt.Errorf("reading where worker %s gets to: %w", w.GetWorkerId(), err)
		}
		if known == nil {
			var err error
			if known, err = loadPlaces(ctx, q, orgID); err != nil {
				return err
			}
		}
		var spaces []string
		for _, a := range w.GetAddressSpaces() {
			spaces = append(spaces, a.GetId())
		}
		w.OnlyReaches = known.only(g, spaces)
	}
	return nil
}

// keepGivingSites does GiveSites again and again, until ctx is over.
func (s *Server) keepGivingSites(ctx context.Context) {
	last := ""
	for {
		if err := s.GiveSites(ctx); err != nil && ctx.Err() == nil {
			if text := err.Error(); text != last {
				s.log.WarnContext(ctx, "new workers don't get their site by themselves for now; still trying", "error", err)
				last = text
			}
		} else {
			last = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(giveSitesEvery):
		}
	}
}

// GiveSites looks once, in all organizations, for workers that have just been let in and that only get into networks at one of several sites. Such a
// worker is for that site from then on. Nobody has to say so, and without that, it would take jobs that it can only refuse. If somebody
// takes the site away again, it stays like that.
func (s *Server) GiveSites(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT org_id FROM workers WHERE site_choice = 'open' AND knows_sites AND guard_reach IS NOT NULL AND checked_at > $1 ORDER BY 1`, s.now().Add(-workerSilent))
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for new workers: %w", err)
	}
	var failed []error
	for _, org := range orgs {
		if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if err := server.LockSettings(ctx, tx, org); err != nil {
				return err
			}
			return s.giveSites(ctx, tx, org)
		}); err != nil {
			failed = append(failed, fmt.Errorf("in the organization %s: %w", org, err)) // the others can still get theirs
		}
	}
	return errors.Join(failed...)
}

func (s *Server) giveSites(ctx context.Context, tx pgx.Tx, org string) error {
	rows, _ := tx.Query(ctx, `SELECT worker_id FROM workers WHERE org_id = $1 AND site_choice = 'open' AND knows_sites AND guard_reach IS NOT NULL ORDER BY worker_id FOR NO KEY UPDATE`, org)
	fresh, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for new workers: %w", err)
	}
	for _, id := range fresh {
		w, err := s.getWorker(ctx, tx, org, id)
		if err != nil {
			return err
		}
		site := w.GetOnlyReaches()
		if site == nil {
			continue
		}
		// One that has scanned something isn't new. Somebody may count on it for more than this site, so the page only offers it.
		var scanned bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM enrichment_jobs WHERE org_id = $1 AND worker_id = $2 AND outcome IN ('complete', 'cut_short'))`, org, id).Scan(&scanned); err != nil {
			return fmt.Errorf("finding out whether worker %s has scanned anything: %w", id, err)
		}
		if scanned {
			if err := server.LeaveWorkerSites(ctx, tx, org, id); err != nil {
				return err
			}
			continue
		}
		if err := server.GiveWorkerSite(ctx, tx, org, id, site.GetId()); err != nil {
			return err
		}
		if err := s.writeLogged(ctx, tx, org, "nobody", "", "", logged{"worker.site_by_itself", id, w.GetName(), compare(nil, facts{"site": site.GetName()})}); err != nil {
			return err
		}
		s.log.InfoContext(ctx, "a new worker only gets into networks at one site, so it's for that one", "worker", id, "site", site.GetId())
	}
	return nil
}
