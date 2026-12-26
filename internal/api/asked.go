package api

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/vulns"
)

const (
	// maxAskedCVEs is how many CVEs of a query each result says something about.
	maxAskedCVEs = 20
	// maxAskedPlaces is how many services with one of them a result lists.
	maxAskedPlaces = 10
)

// askedCVEs returns the CVEs that a query names, in its order. Those that it rules out aren't in there.
func askedCVEs(q *query.Query) []string {
	var out []string
	var look func(list []*query.Object)
	look = func(list []*query.Object) {
		for _, o := range list {
			for _, t := range o.Terms {
				if t.Field.Name != "vuln" || t.Negated {
					continue
				}
				for _, v := range t.Values {
					if id := strings.ToUpper(v.Str); len(out) < maxAskedCVEs && !slices.Contains(out, id) {
						out = append(out, id)
					}
				}
			}
			look(o.Present)
		}
	}
	for _, a := range q.Alternatives {
		look(a.Present)
	}
	return out
}

// servicesOfEach is vulns.ServicesOf for each of several devices.
var servicesOfEach = strings.ReplaceAll(vulns.ServicesOf, "$2", "w.device")

// askedHits says about the devices on a page of results how sure it is that they have the CVEs that were asked
// for, and on which service. Without that, a result only has its worst one, and that's mostly another.
func (s *Server) askedHits(ctx context.Context, orgID string, q *query.Query, hits []*apiv1.Hit) error {
	cves := askedCVEs(q)
	if len(hits) == 0 || len(cves) == 0 {
		return nil
	}
	ids, by := make([]string, len(hits)), map[string]*apiv1.Hit{}
	for i, h := range hits {
		ids[i], by[h.GetDeviceId()] = h.GetDeviceId(), h
	}
	rows, err := s.pool.Query(ctx, `
		SELECT device, cve_id, severity, kev, port, transport, product, version, likely, suppressed FROM (
			SELECT w.device, m.cve_id, c.severity, k.cve_id IS NOT NULL AS kev, m.port, m.transport, s.product, s.version, m.confidence = 'likely' AS likely,
				`+vulns.Suppressed("$1", "w.device", "m.cve_id", "m.port", "$4::timestamptz")+` AS suppressed
			FROM unnest($2::text[]) w (device) CROSS JOIN LATERAL (`+servicesOfEach+` OFFSET 0) o
			JOIN vuln_matches m ON m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port) = (o.address_space_id, o.ip, o.transport, o.port) AND m.cve_id = ANY ($3::text[])
			JOIN active_services s ON s.org_id = $1 AND (s.address_space_id, s.ip, s.transport, s.port) = (m.address_space_id, m.ip, m.transport, m.port)
			JOIN vuln_cves c ON c.cve_id = m.cve_id LEFT JOIN vuln_kev k ON k.cve_id = m.cve_id
			UNION ALL
			SELECT w.device, m.cve_id, c.severity, k.cve_id IS NOT NULL AS kev, m.port, m.transport, m.product, m.version, m.confidence = 'likely' AS likely,
				`+vulns.Suppressed("$1", "w.device", "m.cve_id", "m.port", "$4::timestamptz")+` AS suppressed
			FROM unnest($2::text[]) w (device)
			JOIN active_device_vulns m ON m.org_id = $1 AND m.device_id = w.device AND m.cve_id = ANY ($3::text[])
			JOIN vuln_cves c ON c.cve_id = m.cve_id LEFT JOIN vuln_kev k ON k.cve_id = m.cve_id
		) all_asked`, orgID, ids, cves, s.now())
	if err != nil {
		return fmt.Errorf("asking about vulnerabilities: %w", err)
	}
	var device, cve, severity string
	var exploited bool
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		p := &apiv1.AskedVulnerability_Place{}
		if err := row.Scan(&device, &cve, &severity, &exploited, &p.Port, &p.Transport, &p.Product, &p.Version, &p.Likely, &p.Suppressed); err != nil {
			return struct{}{}, err
		}
		h := by[device]
		i := slices.IndexFunc(h.AskedVulnerabilities, func(v *apiv1.AskedVulnerability) bool { return v.GetCveId() == cve })
		if i < 0 {
			i = len(h.AskedVulnerabilities)
			h.AskedVulnerabilities = append(h.AskedVulnerabilities, &apiv1.AskedVulnerability{CveId: cve, Severity: severity, Exploited: exploited})
		}
		v := h.AskedVulnerabilities[i]
		switch v.Places = append(v.Places, p); {
		case p.GetSuppressed():
			v.Suppressed++
		case p.GetLikely():
			v.Likely++
		default:
			v.Possible++
		}
		return struct{}{}, nil
	})
	if err != nil {
		return fmt.Errorf("asking about vulnerabilities: %w", err)
	}
	for _, h := range hits {
		slices.SortFunc(h.AskedVulnerabilities, func(a, b *apiv1.AskedVulnerability) int {
			return cmp.Compare(slices.Index(cves, a.GetCveId()), slices.Index(cves, b.GetCveId()))
		})
		for _, v := range h.AskedVulnerabilities {
			slices.SortFunc(v.Places, func(a, b *apiv1.AskedVulnerability_Place) int {
				return cmp.Or(comesFirst(!a.GetSuppressed(), !b.GetSuppressed()), comesFirst(a.GetLikely(), b.GetLikely()), cmp.Compare(a.GetPort(), b.GetPort()),
					strings.Compare(a.GetTransport(), b.GetTransport()), strings.Compare(a.GetProduct(), b.GetProduct()), strings.Compare(a.GetVersion(), b.GetVersion()))
			})
			v.Places = v.Places[:min(len(v.Places), maxAskedPlaces)]
		}
	}
	return nil
}

// comesFirst sorts what's true before what isn't.
func comesFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return -1
	}
	return 1
}
