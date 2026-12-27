package vulns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// RepairOf returns which version repairs what's likely for some software. It has one CPE name, that of a match.
func RepairOf(ctx context.Context, q db.Querier, software match.Service) (match.Repair, error) {
	var vendors, products []string
	for _, name := range software.CPEs {
		if n, err := cpe.Parse(name); err == nil {
			for _, p := range n.Key().Aliases() {
				vendors, products = append(vendors, p.Vendor), append(products, p.Name)
			}
		}
	}
	rows, _ := q.Query(ctx, `
		SELECT c.cve_id, left(c.description, 600), c.published_at, c.configurations, c.vendor_configurations FROM vuln_cves c
		WHERE c.cve_id IN (SELECT p.cve_id FROM vuln_cve_products p JOIN unnest($1::text[], $2::text[]) AS n (vendor, product) USING (vendor, product))`, vendors, products)
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r match.Record, err error) {
		var nvd, vendor []byte
		if err := row.Scan(&r.CVE, &r.Description, &r.Published, &nvd, &vendor); err != nil {
			return r, err
		}
		return r, errors.Join(json.Unmarshal(nvd, &r.NVD), json.Unmarshal(vendor, &r.Vendor))
	})
	if err != nil {
		return match.Repair{}, fmt.Errorf("vulns: reading what's known about %v: %w", software.CPEs, err)
	}
	return match.RepairOf(software, records), nil
}

// PackageRepairOf returns which version of its distribution's package somebody should install, and how many of these CVEs that ends.
func PackageRepairOf(ctx context.Context, q db.Querier, p cpe.DistroPackage, cves []string) (version string, ends int, err error) {
	rows, _ := q.Query(ctx, `SELECT cve_id, status, fixed_version FROM vuln_distro_fixes WHERE distro = $1 AND release = $2 AND package = $3`, p.Distro, p.Release, p.Package)
	fixes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[match.PackageFixRow])
	if err != nil {
		return "", 0, fmt.Errorf("vulns: reading what %s has repaired: %w", p.Name(), err)
	}
	version, ends = match.BuildPackageFixes(fixes, false).Repair(p, cves)
	return version, ends, nil
}
