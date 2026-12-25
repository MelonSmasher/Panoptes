// Package commonports knows which open ports are nothing special at a site. Whatever else opens
// there is worth a look.
package commonports

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Ports are the common ones, in order.
type Ports struct {
	TCP, UDP []int32
}

// Default is for an organization that hasn't said anything else: what computers, printers,
// cameras and network gear usually have open.
func Default() Ports {
	return Ports{
		TCP: []int32{22, 53, 80, 135, 139, 443, 445, 515, 548, 554, 631, 3389, 5000, 5900, 7000, 8008, 8009, 8080, 8443, 9100},
		UDP: []int32{53, 67, 68, 123, 137, 138, 161, 500, 1900, 4500, 5353},
	}
}

// Has reports whether a port is one of them. The transport is tcp or udp.
func (p Ports) Has(transport string, port uint32) bool {
	list := p.TCP
	if transport == "udp" {
		list = p.UDP
	}
	return port <= 65535 && slices.Contains(list, int32(port)) //nolint:gosec // just checked
}

// At returns the list that counts at a site: its own, or the organization's, or the default.
// Without a site, it's the organization's.
func At(ctx context.Context, q db.Querier, orgID, siteID string) (Ports, error) {
	var p Ports
	err := q.QueryRow(ctx, `
		SELECT tcp, udp FROM (
			SELECT 1 AS place, tcp, udp FROM site_common_ports WHERE org_id = $1 AND site_id = $2
			UNION ALL SELECT 2, tcp, udp FROM common_ports WHERE org_id = $1) p ORDER BY place LIMIT 1`, orgID, siteID).Scan(&p.TCP, &p.UDP)
	if errors.Is(err, pgx.ErrNoRows) {
		return Default(), nil
	}
	if err != nil {
		return p, fmt.Errorf("commonports: %w", err)
	}
	return p, nil
}
