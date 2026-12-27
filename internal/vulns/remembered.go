package vulns

import (
	"context"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Repairs finds out which versions repair some software, and remembers them until a record about the product changes. It only goes by what's
// published, so it's the same for every organization. MySQL has thousands of records, and it takes a while to go through them for each version.
type Repairs struct {
	mu sync.Mutex
	of recent[cpe.Product, *repairsOfProduct]
}

// repairsOfProduct are the versions for the software with one name. Whoever has the lock works them out.
type repairsOfProduct struct {
	mu sync.Mutex
	// stamp stands for the records that they're from.
	stamp    string
	versions recent[string, match.Repair]
}

const (
	// mostRemembered is for how many versions of a product, and mostProducts for how many products. Any device can say that it has a new one.
	mostRemembered = 1000
	mostProducts   = 200
	// besides is for how many products it reads the records at the same time, and how many versions of each it works out.
	besides = 4
)

// NewRepairs returns one that doesn't know any yet.
func NewRepairs() *Repairs {
	return &Repairs{of: recent[cpe.Product, *repairsOfProduct]{most: mostProducts}}
}

// recent remembers so many values, and forgets the one that nobody has asked for the longest.
type recent[K comparable, V any] struct {
	most  int
	asked uint64
	all   map[K]*remembered[V]
}

type remembered[V any] struct {
	value V
	asked uint64 // the last time
}

func (r *recent[K, V]) get(key K) (value V, ok bool) {
	have := r.all[key]
	if have == nil {
		return value, false
	}
	r.asked++
	have.asked = r.asked
	return have.value, true
}

func (r *recent[K, V]) put(key K, value V) {
	if r.all == nil {
		r.all = map[K]*remembered[V]{}
	}
	if r.all[key] == nil && len(r.all) >= r.most {
		var oldest K
		first := true
		for k, have := range r.all {
			if first || have.asked < r.all[oldest].asked {
				oldest, first = k, false
			}
		}
		delete(r.all, oldest)
	}
	r.asked++
	r.all[key] = &remembered[V]{value, r.asked}
}

// keyOf is the same for software for which the same version repairs it.
func keyOf(software match.Service) string { return fmt.Sprintf("%+v", software) }

// For returns the version for each piece of software, by keyOf. Each has one CPE name. q has to take several questions at once, so it's no transaction.
func (r *Repairs) For(ctx context.Context, q db.Querier, software []match.Service) (map[string]match.Repair, error) {
	asked := map[cpe.Product]map[string]match.Service{}
	for _, s := range software {
		n, err := cpe.Parse(s.CPEs[0])
		if err != nil {
			continue // no record can name it
		}
		p := n.Key()
		if asked[p] == nil {
			asked[p] = map[string]match.Service{}
		}
		asked[p][keyOf(s)] = s
	}
	stamps, err := stampsOf(ctx, q, asked)
	if err != nil {
		return nil, err
	}
	var mu sync.Mutex
	out := map[string]match.Repair{}
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(besides)
	for p, wanted := range asked {
		g.Go(func() error {
			found, err := r.product(p).versionsOf(ctx, q, p, stamps[p], wanted)
			mu.Lock()
			defer mu.Unlock()
			for key, version := range found {
				out[key] = version
			}
			return err
		})
	}
	return out, g.Wait()
}

func (r *Repairs) product(p cpe.Product) *repairsOfProduct {
	r.mu.Lock()
	defer r.mu.Unlock()
	if have, ok := r.of.get(p); ok {
		return have
	}
	o := &repairsOfProduct{versions: recent[string, match.Repair]{most: mostRemembered}}
	r.of.put(p, o)
	return o
}

// versionsOf returns what's wanted, and reads the records only if one of them isn't known yet or something has changed.
func (o *repairsOfProduct) versionsOf(ctx context.Context, q db.Querier, p cpe.Product, stamp string, wanted map[string]match.Service) (map[string]match.Repair, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.readVersions(ctx, q, p, stamp, wanted, false)
}

// A retry computes every requested version from one set of records, including cache hits.
func (o *repairsOfProduct) readVersions(ctx context.Context, q db.Querier, p cpe.Product, stamp string, wanted map[string]match.Service, retry bool) (map[string]match.Repair, error) {
	out, missing := map[string]match.Repair{}, []string{}
	for key := range wanted {
		if have, ok := o.versions.get(key); ok && !retry && o.stamp == stamp {
			out[key] = have
		} else {
			missing = append(missing, key)
		}
	}
	if len(missing) == 0 {
		return out, nil
	}
	list, err := recordsAbout(ctx, q, wanted[missing[0]])
	if err != nil {
		return nil, err
	}
	records := match.Read(list)
	found := make([]match.Repair, len(missing))
	g, working := errgroup.WithContext(ctx)
	g.SetLimit(besides)
	for i, key := range missing {
		g.Go(func() error {
			if working.Err() == nil { // otherwise, nobody waits for it any more
				found[i] = records.RepairOf(wanted[key])
			}
			return working.Err()
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	for i, key := range missing {
		out[key] = found[i]
	}
	// If the catalog changed during the read, cached and newly computed targets may disagree.
	now, err := stampsOf(ctx, q, map[cpe.Product]bool{p: true})
	if err != nil {
		return nil, err
	}
	if now[p] != stamp {
		if retry {
			return out, nil // one consistent set of records, too old to cache
		}
		return o.readVersions(ctx, q, p, now[p], wanted, true)
	}
	if o.stamp != stamp {
		o.stamp, o.versions = stamp, recent[string, match.Repair]{most: mostRemembered}
	}
	for i, key := range missing {
		o.versions.put(key, found[i])
	}
	return out, nil
}

// stampsOf returns something for each product that changes with the records about it. xmin is the transaction that has written a row last, so
// it's another one after every change, whoever makes it.
func stampsOf[T any](ctx context.Context, q db.Querier, products map[cpe.Product]T) (map[cpe.Product]string, error) {
	var list []cpe.Product
	var at []int32
	var vendors, names []string
	for p := range products {
		for _, a := range p.Aliases() {
			at, vendors, names = append(at, int32(len(list))), append(vendors, a.Vendor), append(names, a.Name) //nolint:gosec // there aren't that many
		}
		list = append(list, p)
	}
	rows, _ := q.Query(ctx, `
		SELECT n.at, md5(string_agg(c.cve_id || ' ' || c.xmin::text, ' ' ORDER BY c.cve_id COLLATE "C"))
		FROM (SELECT DISTINCT n.at, p.cve_id FROM unnest($1::int[], $2::text[], $3::text[]) AS n (at, vendor, product) JOIN vuln_cve_products p USING (vendor, product)) n
		JOIN vuln_cves c USING (cve_id) GROUP BY n.at`, at, vendors, names)
	out := map[cpe.Product]string{}
	var i int32
	var stamp string
	if _, err := pgx.ForEachRow(rows, []any{&i, &stamp}, func() error {
		out[list[i]] = stamp
		return nil
	}); err != nil {
		return nil, fmt.Errorf("vulns: looking whether the records have changed: %w", err)
	}
	return out, nil
}
