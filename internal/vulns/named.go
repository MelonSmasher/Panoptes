package vulns

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

const (
	// namedFor is how long a CVE is shown whose versions nobody can compare. In 2026, the NVD had looked into every
	// one of them after five months. One that attackers use stays.
	namedFor = 180 * 24 * time.Hour
	// newFor is how long one is shown for software that doesn't say its version. It's what's new, and not a list of
	// all that this software has ever had.
	newFor = 90 * 24 * time.Hour
	// maxByName is how many CVEs there are for each piece of software, the worst ones.
	maxByName = 100
	// maxText is how much of a CVE's description comes with it, in characters.
	maxText = 500
)

// ByName is software of a device that CVEs name, while nobody can tell whether it has them.
type ByName struct {
	Product string
	// Version is empty if the service doesn't say it. Then the CVEs are those of the last 90 days. Otherwise
	// they're those whose versions can't be read.
	Version string
	// Ports is empty if it's what the device runs itself.
	Ports []int
	// Total is how many CVEs there are, and Exploited how many of them attackers use. CVEs has the worst.
	Total, Exploited int
	CVEs             []NamedCVE
}

// NamedCVE is one of these CVEs.
type NamedCVE struct {
	ID, Severity, Description string
	CVSSVersion, CVSSVector   *string
	CVSS, EPSS                *float32
	Published                 time.Time
	// OpenPorts are those of the software's ports where nobody has suppressed it. What the device runs itself has none.
	OpenPorts []int
	// Says is what the vendor writes about the versions, or empty.
	Says string
	// Exploited is set if CISA's catalog has it.
	Exploited *Exploited
}

// Exploited is what CISA's catalog says.
type Exploited struct {
	Name, Action string
	Added        time.Time
	Due          *time.Time
	Ransomware   bool
}

// named returns the CVEs that attackers use and that name software of the device, while nobody can tell whether its
// version has them. It leaves out those that people have been told of, those that somebody has suppressed, and those in
// about, which the device has for sure. Software counts if it says its version and is really there: not if a proxy
// passes it on, because then it may run on another machine. What the device was last known to run counts while nobody
// can see what it runs now, as for matches. And so does what the device runs itself, such as EXOS.
func (v *visit) named(ctx context.Context, about map[string]*known) ([]*known, error) {
	at := map[cpe.Product]map[int]software{} // by the number of the service
	var vendors, products []string
	for i, s := range v.services {
		if s.warm { // the same port is in there already, with what runs there now
			continue
		}
		for _, name := range s.cpes {
			said, err := cpe.Parse(name)
			if err != nil || said.Part != "a" && s.clue == "" || slices.Contains(s.passedOn, name) {
				continue
			}
			n := said.Normalize()
			if !n.HasVersion() {
				continue
			}
			if at[n.Key()] == nil {
				at[n.Key()] = map[int]software{}
				vendors, products = append(vendors, n.Vendor), append(products, n.Product)
			}
			called, version := ownName(said, len(s.cpes) == 1, s.product, s.version)
			at[n.Key()][i] = software{called, version}
		}
	}
	if len(at) == 0 {
		return nil, nil
	}
	rows, _ := v.Query(ctx, `
		SELECT n.vendor, n.product, n.cve_id, n.says, c.severity, c.cvss, e.score
		FROM unnest($3::text[], $4::text[]) AS p (vendor, product) JOIN vuln_cve_named n USING (vendor, product) JOIN vuln_kev k USING (cve_id)
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_epss e USING (cve_id)
		WHERE NOT EXISTS (SELECT 1 FROM vuln_device_cves d WHERE d.org_id = $1 AND d.device_id = $2 AND d.cve_id = n.cve_id AND (d.told_kev OR d.told_possible))`,
		v.org, v.id, vendors, products)
	type one struct {
		product cpe.Product
		known
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (o one, err error) {
		return o, row.Scan(&o.product.Vendor, &o.product.Name, &o.id, &o.says, &o.severity, &o.cvss, &o.epss)
	})
	if err != nil {
		return nil, fmt.Errorf("looking for what attackers use by name: %w", err)
	}
	if len(found) == 0 {
		return nil, nil
	}
	hidden, err := suppressedOn(ctx, v.Tx, v.org, v.id, v.now)
	if err != nil {
		return nil, err
	}
	byID := map[string]*known{}
	for _, o := range found {
		if about[o.id] != nil {
			continue
		}
		for _, i := range slices.Sorted(maps.Keys(at[o.product])) {
			s := v.services[i]
			if hidden[onPort{o.id, 0}] || hidden[onPort{o.id, s.port}] {
				continue
			}
			k := byID[o.id]
			if k == nil {
				k = &known{id: o.id, severity: o.severity, cvss: o.cvss, epss: o.epss, says: o.says, kev: true, fresh: true, news: v.news[o.id], called: map[int]software{}}
				byID[o.id] = k
			}
			k.fresh, k.news = k.fresh && s.fresh, k.news || v.news[s.String()]
			if len(k.places) < maxPlaces && !slices.Contains(k.places, i) {
				k.places, k.called[i] = append(k.places, i), at[o.product][i]
			}
		}
	}
	return slices.SortedFunc(maps.Values(byID), worst), nil
}

// NamedFor returns what there is by name for the software of a device, the worst first. Nothing about it is kept:
// these are no matches, so they're in no count, no search and no trend. What a proxy passes on is left out, because it
// may run on another machine, and people would look on the wrong one. While nobody can see what the device runs now, it's
// what it was last known to run.
func NamedFor(ctx context.Context, q db.Querier, org, device string, now time.Time) ([]ByName, error) {
	type key struct {
		product cpe.Product // under the name that Panoptes has for it
		version string
	}
	software := map[key]*ByName{}
	rows, _ := q.Query(ctx, `SELECT product, version, port, cpes, whole FROM (
		SELECT s.product, s.version, s.port, s.ip, s.cpes, CASE WHEN s.protocol = 'http' THEN s.service END AS whole FROM (`+ServicesOf+`) o
			JOIN active_services s ON s.org_id = $1 AND (s.address_space_id, s.ip, s.transport, s.port) = (o.address_space_id, o.ip, o.transport, o.port)
		UNION ALL SELECT l.product, l.version, l.port, l.ip, l.cpes, l.signs FROM device_last_services_now l WHERE l.org_id = $1 AND l.device_id = $2 AND l.in_use
		) x WHERE cpes <> '{}' ORDER BY port, ip`, org, device)
	var product, version string
	var port int
	var cpes []string
	var whole []byte
	if _, err := pgx.ForEachRow(rows, []any{&product, &version, &port, &cpes, &whole}, func() error {
		passedOn := passedOnAt(whole, cpes)
		for _, s := range cpes {
			said, err := cpe.Parse(s)
			if err != nil || said.Part != "a" || slices.Contains(passedOn, s) {
				continue
			}
			n := said.Normalize()
			called, its := ownName(said, len(cpes) == 1, product, version)
			k := key{product: n.Key(), version: its}
			one := software[k]
			if one == nil {
				one = &ByName{Product: called, Version: k.version}
				software[k] = one
			}
			if !slices.Contains(one.Ports, port) {
				one.Ports = append(one.Ports, port)
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("vulns: reading a device's software: %w", err)
	}
	system, err := systemOf(ctx, q, org, device)
	if err != nil {
		return nil, fmt.Errorf("vulns: %w", err)
	}
	if system != nil {
		if said, err := cpe.Parse(system.cpes[0]); err == nil {
			software[key{said.Normalize().Key(), system.version}] = &ByName{Product: system.product, Version: system.version}
		}
	}
	if len(software) == 0 {
		return nil, nil
	}

	// Which names to look for, and what Panoptes calls that. The vendors' statements only have those names.
	// Software without a version also has whatever is new about it. That can be thousands of CVEs, so the others don't ask.
	var vendors, products, calls []string
	var silent []bool
	for k := range software {
		for _, p := range k.product.Aliases() {
			vendors, products, calls, silent = append(vendors, p.Vendor), append(products, p.Name), append(calls, k.product.Vendor+":"+k.product.Name), append(silent, k.version == "")
		}
	}
	type found struct {
		NamedCVE
		// unread says that nobody can read its versions. Otherwise, they're only of no use without the software's.
		unread bool
	}
	about := map[string][]found{}
	rows, _ = q.Query(ctx, `
		WITH names AS (SELECT vendor, product, called, bool_or(silent) AS silent
			FROM unnest($1::text[], $2::text[], $3::text[], $7::boolean[]) AS n (vendor, product, called, silent) GROUP BY 1, 2, 3),
		about AS (SELECT called, cve_id, bool_or(unread) AS unread, max(says) AS says FROM (
			SELECT n.called, u.cve_id, true AS unread, u.says FROM names n JOIN vuln_cve_named u USING (vendor, product)
			UNION ALL SELECT n.called, p.cve_id, false, '' FROM names n JOIN vuln_cve_products p USING (vendor, product) WHERE n.silent) x GROUP BY 1, 2)
		SELECT a.called, a.unread, a.says, c.cve_id, c.severity, left(c.description, $6), c.cvss_version, c.cvss_vector, c.cvss, e.score, c.published_at,
			k.name, k.action, k.added_on, k.due_on, k.ransomware
		FROM about a JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_epss e USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
		WHERE c.published_at > $4 OR a.unread AND (c.published_at > $5 OR k.cve_id IS NOT NULL)`,
		vendors, products, calls, now.Add(-newFor), now.Add(-namedFor), maxText, silent)
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var called string
		var f found
		var name, action *string
		var added, due *time.Time
		var ransomware *bool
		err := row.Scan(&called, &f.unread, &f.Says, &f.ID, &f.Severity, &f.Description, &f.CVSSVersion, &f.CVSSVector, &f.CVSS, &f.EPSS, &f.Published,
			&name, &action, &added, &due, &ransomware)
		if err == nil && name != nil {
			f.Exploited = &Exploited{Name: *name, Action: *action, Added: *added, Due: due, Ransomware: *ransomware}
		}
		about[called] = append(about[called], f)
		return struct{}{}, err
	})
	if err != nil {
		return nil, fmt.Errorf("vulns: looking for a device's software by name: %w", err)
	}
	hidden, err := suppressedOn(ctx, q, identity.OrgID(org), identity.DeviceID(device), now)
	if err != nil {
		return nil, err
	}

	var out []ByName
	for k, one := range software {
		for _, f := range about[k.product.Vendor+":"+k.product.Name] {
			recent := f.Published.After(now.Add(-newFor))
			if k.version != "" && !f.unread || k.version == "" && !recent {
				continue
			}
			for _, port := range one.Ports {
				if !hidden[onPort{f.ID, 0}] && !hidden[onPort{f.ID, port}] {
					f.OpenPorts = append(f.OpenPorts, port)
				}
			}
			if len(f.OpenPorts) == 0 && (len(one.Ports) > 0 || hidden[onPort{f.ID, 0}]) {
				continue
			}
			one.CVEs = append(one.CVEs, f.NamedCVE)
			if one.Total++; f.Exploited != nil {
				one.Exploited++
			}
		}
		if one.Total == 0 {
			continue
		}
		slices.SortFunc(one.CVEs, worseByName)
		one.CVEs = one.CVEs[:min(len(one.CVEs), maxByName)]
		out = append(out, *one)
	}
	slices.SortFunc(out, func(a, b ByName) int {
		return cmp.Or(cmp.Compare(rankOf(a.Version == ""), rankOf(b.Version == "")), worseByName(a.CVEs[0], b.CVEs[0]), cmp.Compare(a.Product, b.Product), cmp.Compare(a.Version, b.Version))
	})
	return out, nil
}

// ownName returns what to call a piece of software that a service has, and its version, or "" if it doesn't say one. A
// service is called after the application, and that comes with a web server: nginx in front of Jenkins has the names of
// both, and says "Jenkins 2.440". So its own words only count if it's just one thing.
func ownName(said cpe.Name, alone bool, product, version string) (called, its string) {
	n := said.Normalize()
	called = strings.ReplaceAll(n.Product, "_", " ")
	if n.HasVersion() {
		its = said.Version
	}
	if alone {
		called = cmp.Or(product, called)
		if its != "" {
			its = cmp.Or(version, its)
		}
	}
	return called, its
}

// passedOnAt returns those of a service's CPE names that a proxy on its port surely passes on. whole is all that was
// found there, or proxies.Signs of it.
func passedOnAt(whole []byte, cpes []string) []string {
	x := &enrichv1.Service{}
	if len(whole) == 0 || proto.Unmarshal(whole, x) != nil {
		return nil
	}
	return proxies.Of(x).PassedOn(cpes)
}

func rankOf(last bool) int {
	if last {
		return 1
	}
	return 0
}

// worseByName sorts the worst first.
func worseByName(a, b NamedCVE) int {
	value := func(v *float32) float32 {
		if v == nil {
			return -1
		}
		return *v
	}
	severity := func(c NamedCVE) int {
		return slices.Index([]string{"critical", "high", "medium", "low", "unknown"}, c.Severity)
	}
	return cmp.Or(cmp.Compare(rankOf(a.Exploited == nil), rankOf(b.Exploited == nil)), cmp.Compare(severity(a), severity(b)),
		cmp.Compare(value(b.CVSS), value(a.CVSS)), cmp.Compare(value(b.EPSS), value(a.EPSS)), cmp.Compare(b.ID, a.ID))
}
