package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// giveSitesEvery is how often this looks whether workers get into networks at other sites than before. A worker says where it gets to with its first
// word, so it has its sites by the second one.
const giveSitesEvery = 5 * time.Second

// guardSettles is how long a guard has to have said the same before a worker gets its first site or loses one because of it. An interface that restarts
// has no networks for a moment. site_for_scans in the database has it too.
const guardSettles = 5 * time.Minute

// places are the networks of an organization, and at which sites each is.
type places struct {
	sites map[string]*apiv1.Named
	// at are the sites that each address space has.
	at     map[string][]string
	ranges map[string]*siteRanges // of each address space
}

type siteRanges struct {
	sites  map[netip.Prefix][]string
	sorted []netip.Prefix // each one comes before those within it
}

func newPlaces() *places {
	return &places{sites: map[string]*apiv1.Named{}, at: map[string][]string{}, ranges: map[string]*siteRanges{}}
}

func loadPlaces(ctx context.Context, q db.Querier, orgID string) (*places, error) {
	p := newPlaces()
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
			p.add(space, site, *cidr)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which networks are at which site: %w", err)
	}
	p.sort()
	return p, nil
}

func (p *places) add(space, site string, cidr netip.Prefix) {
	r := p.ranges[space]
	if r == nil {
		r = &siteRanges{sites: map[netip.Prefix][]string{}}
		p.ranges[space] = r
	}
	if r.sites[cidr] == nil {
		r.sorted = append(r.sorted, cidr)
	}
	if !slices.Contains(r.sites[cidr], site) {
		r.sites[cidr] = append(r.sites[cidr], site)
	}
}

func (p *places) sort() {
	for _, r := range p.ranges {
		slices.SortFunc(r.sorted, func(a, b netip.Prefix) int {
			return cmp.Or(a.Addr().Compare(b.Addr()), cmp.Compare(a.Bits(), b.Bits()))
		})
	}
}

// holder returns the smallest range that a network is in.
func (r *siteRanges) holder(n netip.Prefix) (netip.Prefix, bool) {
	for bits := n.Bits(); bits >= 0; bits-- {
		if h := netip.PrefixFrom(n.Addr(), bits).Masked(); r.sites[h] != nil {
			return h, true
		}
	}
	return netip.Prefix{}, false
}

// within returns the ranges that are smaller than a network, and in it.
func (r *siteRanges) within(n netip.Prefix) (list []netip.Prefix) {
	i, _ := slices.BinarySearchFunc(r.sorted, n.Addr(), func(p netip.Prefix, a netip.Addr) int { return p.Addr().Compare(a) })
	for ; i < len(r.sorted) && n.Contains(r.sorted[i].Addr()); i++ {
		if r.sorted[i].Bits() > n.Bits() {
			list = append(list, r.sorted[i])
		}
	}
	return list
}

// part counts the networks of a site that have IPv4, and those that a worker gets into, if only into a part of one.
func (p *places) part(g *guardReach, spaces []string, site string) (reached, networks uint32) {
	for _, space := range spaces {
		r := p.ranges[space]
		if r == nil {
			continue
		}
		for _, cidr := range r.sorted {
			if cidr.Addr().Is4() && slices.Contains(r.sites[cidr], site) {
				networks++
				if _, some := g.lets(cidr); some {
					reached++
				}
			}
		}
	}
	return reached, networks
}

// choices is how many sites these address spaces have.
func (p *places) choices(spaces []string) int {
	all := map[string]bool{}
	for _, space := range spaces {
		for _, site := range p.at[space] {
			all[site] = true
		}
	}
	return len(all)
}

// sitesOf returns the sites of the ranges that a network is in, or that are in it. It isn't sure in doubt: the network has to be in a range, each range at
// one site only, and the address spaces mustn't disagree. Nobody takes a network for one of some site just because it hasn't been entered yet.
func (p *places) sitesOf(n netip.Prefix, spaces []string) (found []string, sure bool) {
	held := false
	for _, space := range spaces {
		r := p.ranges[space]
		if r == nil {
			continue
		}
		list := r.within(n)
		if h, ok := r.holder(n); ok {
			held, list = true, append(list, h)
		}
		var sites []string
		for _, cidr := range list {
			if len(r.sites[cidr]) > 1 {
				return nil, false // two sites have the same range, and it's at one of them
			}
			sites = append(sites, r.sites[cidr]...)
		}
		slices.Sort(sites)
		sites = slices.Compact(sites)
		switch {
		case len(found) == 0:
			found = sites
		case len(sites) > 0 && !slices.Equal(found, sites):
			return nil, false
		}
	}
	// Every interface has IPv6 networks as well, and hardly anybody enters those. But a default route has everything in it.
	return found, held || len(found) == 0 && n.Addr().Unmap().Is6()
}

// reached returns the sites that a worker for these address spaces gets into networks at, sorted. Networks in doubt are left out, and then it isn't sure
// that those are all.
func (p *places) reached(g *guardReach, spaces []string) (found []string, sure bool) {
	if g == nil || !g.Only {
		return nil, false
	}
	sure = true
	for _, open := range g.Open {
		if here, certain := p.sitesOf(open.Network.Masked(), spaces); certain {
			found = append(found, here...)
		} else {
			sure = false
		}
	}
	slices.Sort(found)
	return slices.Compact(found), sure
}

// guarded is a worker, and what its host's firewall guard lets it into.
type guarded struct {
	id, name      string
	reach         *guardReach // nil if it hasn't said anything about one
	spaces, sites []string
	follows       bool // nobody has chosen its sites, and it goes by them
	live          bool // it's there, and doesn't wait for its guard
	settled       bool // its guard has said the same for a while
}

// guards are the workers of an organization.
type guards struct {
	list   []*guarded
	places *places
}

func (s *Server) loadGuards(ctx context.Context, q db.Querier, org string) (*guards, error) {
	d, now := &guards{}, s.now()
	rows, _ := q.Query(ctx, `
		SELECT w.worker_id, w.name, w.guard_reach, ARRAY(SELECT a.address_space_id FROM worker_address_spaces a WHERE a.org_id = w.org_id AND a.worker_id = w.worker_id ORDER BY 1),
			CASE WHEN w.knows_sites THEN ARRAY(SELECT l.site_id FROM worker_sites l WHERE l.org_id = w.org_id AND l.worker_id = w.worker_id ORDER BY 1) ELSE '{}' END,
			w.site_choice <> 'people' AND w.knows_sites AND w.guard_reach IS NOT NULL,
			coalesce(w.checked_at > $2 AND w.checked_at >= k.enrolled_at, false) AND w.waits_for_guard = '', coalesce(w.guard_reach_at <= $3, false)
		FROM workers w JOIN worker_keys k ON k.org_id = w.org_id AND k.worker_id = w.worker_id AND k.revoked_at IS NULL
		WHERE w.org_id = $1 ORDER BY w.worker_id`, org, now.Add(-workerSilent), now.Add(-guardSettles))
	var err error
	if d.list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*guarded, error) {
		w := &guarded{}
		err := row.Scan(&w.id, &w.name, &w.reach, &w.spaces, &w.sites, &w.follows, &w.live, &w.settled)
		slices.Sort(w.sites)
		return w, err
	}); err != nil {
		return nil, fmt.Errorf("reading where workers get to: %w", err)
	}
	if slices.ContainsFunc(d.list, func(w *guarded) bool { return w.follows }) {
		if d.places, err = loadPlaces(ctx, q, org); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// wanted returns the sites that a worker is to be for: all where it gets into a network. What it doesn't get into there is up to others, see
// site_for_scans in the database. While one of its networks is in doubt, it loses none. One without sites gets none then either: it may be the only
// one that scans the network in doubt, and that's only so without sites.
func (d *guards) wanted(w *guarded) []string {
	sites, sure := d.places.reached(w.reach, w.spaces)
	if len(sites) == 0 || len(w.sites) == 0 && (!sure || !w.settled || d.places.choices(w.spaces) < 2) {
		return w.sites
	}
	if !sure || !w.settled {
		sites = append(sites, w.sites...)
		slices.Sort(sites)
		sites = slices.Compact(sites)
	}
	// With more than a worker can have, it stays as it is, and others do what it could.
	if len(sites) > permissions.MaxSites || len(sites)*len(w.spaces) > permissions.MaxLanes {
		return w.sites
	}
	return sites
}

// noteGuards says of the workers whose sites nobody has chosen whether those are still the ones that their guards let them into networks at, and
// where that's only a part of a site.
func (s *Server) noteGuards(ctx context.Context, q db.Querier, orgID string, workers []*apiv1.Worker) error {
	d, err := s.loadGuards(ctx, q, orgID)
	if err != nil {
		return err
	}
	for _, w := range workers {
		i := slices.IndexFunc(d.list, func(g *guarded) bool { return g.follows && g.id == w.GetWorkerId() })
		if i < 0 {
			continue
		}
		g := d.list[i]
		reached, sure := d.places.reached(g.reach, g.spaces)
		w.FollowsGuard = len(g.sites) > 0 && sure && slices.Equal(reached, g.sites)
		for _, site := range g.sites {
			if reached, networks := d.places.part(g.reach, g.spaces, site); reached < networks {
				w.Partly = append(w.Partly, &apiv1.Worker_Part{Site: d.places.sites[site], Reached: reached, Networks: networks})
			}
		}
	}
	return nil
}

// keepGivingSites does GiveSites again and again, until ctx is over.
func (s *Server) keepGivingSites(ctx context.Context) {
	last := ""
	for {
		if err := s.GiveSites(ctx); err != nil && ctx.Err() == nil {
			if text := err.Error(); text != last {
				s.log.WarnContext(ctx, "workers don't get the sites that they get into by themselves for now; still trying", "error", err)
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

// GiveSites looks once, in all organizations, for workers whose sites nobody has chosen, and has each be for those that its firewall guard lets it into
// networks at. Nobody has to say so. Without that, it would take jobs that it can only refuse. Once somebody changes a worker's sites, they stay
// like that.
func (s *Server) GiveSites(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT org_id FROM workers WHERE site_choice <> 'people' AND knows_sites AND guard_reach IS NOT NULL AND checked_at > $1 ORDER BY 1`, s.now().Add(-workerSilent))
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for workers without a choice of sites: %w", err)
	}
	var failed []error
	for _, org := range orgs {
		// Nearly always, there's nothing to do. Then nobody who changes settings has to wait for this.
		found := false
		err := s.eachMoved(ctx, s.pool, org, func(*guards, *guarded, []string) (bool, error) { found = true; return false, nil })
		if err == nil && found {
			err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
				if err := server.LockSettings(ctx, tx, org); err != nil {
					return err
				}
				return s.giveSites(ctx, tx, org)
			})
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("in the organization %s: %w", org, err)) // the others can still get theirs
		}
	}
	return errors.Join(failed...)
}

// eachMoved calls do for each worker that's to be for other sites than it is, although nobody has chosen those, until that says that it's enough.
func (s *Server) eachMoved(ctx context.Context, q db.Querier, org string, do func(d *guards, w *guarded, sites []string) (more bool, err error)) error {
	d, err := s.loadGuards(ctx, q, org)
	if err != nil {
		return err
	}
	for _, w := range d.list {
		if !w.follows || !w.live {
			continue
		}
		sites := d.wanted(w)
		if slices.Equal(sites, w.sites) {
			continue
		}
		if more, err := do(d, w, sites); err != nil || !more {
			return err
		}
	}
	return nil
}

func (s *Server) giveSites(ctx context.Context, tx pgx.Tx, org string) error {
	return s.eachMoved(ctx, tx, org, func(d *guards, w *guarded, sites []string) (bool, error) {
		if err := server.GiveWorkerSites(ctx, tx, org, w.id, sites); err != nil {
			return false, err
		}
		if err := s.writeLogged(ctx, tx, org, "nobody", "", "", logged{"worker.site_by_itself", w.id, w.name, d.places.moved(w.sites, sites)}); err != nil {
			return false, err
		}
		s.log.InfoContext(ctx, "a worker is for the sites that its firewall guard lets it into networks at", "worker", w.id, "sites", sites, "before", w.sites)
		return true, nil
	})
}

// moved says for the log of changes which sites a worker had, and which it has now, by their names.
func (p *places) moved(from, to []string) map[string]any {
	names := func(sites []string) string {
		var out []string
		for _, id := range sites {
			out = append(out, p.sites[id].GetName())
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	what := "sites"
	if len(from) < 2 && len(to) < 2 {
		what = "site"
	}
	if len(from) == 0 {
		return compare(nil, facts{what: names(to)})
	}
	return compare(facts{what: names(from)}, facts{what: names(to)})
}
