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

// RepairOf returns which version repairs what's likely for some software: name is the CPE name of a match, and os
// the system that its service names.
func RepairOf(ctx context.Context, q db.Querier, name, os string) (match.Repair, error) {
	var vendors, products []string
	if n, err := cpe.Parse(name); err == nil {
		for _, p := range n.Key().Aliases() {
			vendors, products = append(vendors, p.Vendor), append(products, p.Name)
		}
	}
	rows, _ := q.Query(ctx, `
		SELECT c.cve_id, c.published_at, c.configurations, c.vendor_configurations FROM vuln_cves c
		WHERE c.cve_id IN (SELECT p.cve_id FROM vuln_cve_products p JOIN unnest($1::text[], $2::text[]) AS n (vendor, product) USING (vendor, product))`, vendors, products)
	records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (r match.Record, err error) {
		var nvd, vendor []byte
		if err := row.Scan(&r.CVE, &r.Published, &nvd, &vendor); err != nil {
			return r, err
		}
		return r, errors.Join(json.Unmarshal(nvd, &r.NVD), json.Unmarshal(vendor, &r.Vendor))
	})
	if err != nil {
		return match.Repair{}, fmt.Errorf("vulns: reading what's known about %s: %w", name, err)
	}
	return match.RepairOf(name, os, records), nil
}
