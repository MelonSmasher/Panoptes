package api

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// addSites adds to a device's web servers what they have for each of their names. list are the services that those of d come from.
func (s *Server) addSites(ctx context.Context, orgID string, d *apiv1.Device, list []indexer.Service) error {
	type place struct {
		space, ip string
		port      int
	}
	at := map[place][]*apiv1.WebSite{}
	var p place
	var status int64
	var ends *time.Time
	var first, last time.Time
	var ips, ids, names []string
	one := &apiv1.WebSite{}
	rows, _ := s.pool.Query(ctx, `
		SELECT w.address_space_id, host(w.ip), w.port, w.name, w.secure, w.status, w.title, w.leads_to, w.cert_not_after, w.cert_for_another, w.first_seen, w.last_seen, w.like_unknown, o.ips, o.ids, o.names
		FROM bindings b JOIN web_sites w USING (org_id, address_space_id, ip, generation)
		-- A pair of proxies has the same sites on two devices.
		CROSS JOIN LATERAL (SELECT array_agg(host(x.ip) ORDER BY x.ip) AS ips, array_agg(y.device_id ORDER BY x.ip) AS ids, array_agg(coalesce(`+calledName+`, '') ORDER BY x.ip) AS names
			FROM web_sites x JOIN bindings y USING (org_id, address_space_id, ip, generation) JOIN devices d ON d.org_id = y.org_id AND d.device_id = y.device_id
			WHERE x.org_id = w.org_id AND x.name = w.name AND NOT x.like_address AND x.like_unknown = w.like_unknown AND x.gone_at IS NULL AND y.closed_at IS NULL AND NOT y.contested AND y.device_id IS NOT NULL AND y.device_id <> b.device_id) o
		WHERE b.org_id = $1 AND b.device_id = $2 AND b.closed_at IS NULL AND NOT b.contested AND NOT w.like_address AND (NOT w.like_unknown OR w.status >= 500) AND w.gone_at IS NULL
		ORDER BY w.like_unknown, w.name`, orgID, d.GetDeviceId())
	if _, err := pgx.ForEachRow(rows, []any{&p.space, &p.ip, &p.port, &one.Name, &one.Secure, &status, &one.Title, &one.LeadsTo, &ends, &one.CertificateForAnother, &first, &last, &one.NoSite, &ips, &ids, &names}, func() error {
		site := &apiv1.WebSite{Name: one.GetName(), Secure: one.GetSecure(), Status: uint32(status), Title: one.GetTitle(), LeadsTo: one.GetLeadsTo(), CertificateForAnother: one.GetCertificateForAnother(), //nolint:gosec // an HTTP status
			CertificateExpiresAt: timestamp(ends), FirstSeenAt: timestamp(&first), LastSeenAt: timestamp(&last), NoSite: one.GetNoSite()}
		for i, ip := range ips {
			site.AlsoAt = append(site.AlsoAt, &apiv1.WebSite_Address{Ip: ip, Device: &apiv1.Named{Id: ids[i], Name: names[i]}})
		}
		at[p] = append(at[p], site)
		return nil
	}); err != nil {
		return fmt.Errorf("reading the sites of web servers: %w", err)
	}
	if len(at) == 0 {
		return nil
	}
	// The same site at two addresses of the device is one, unless only one of them has a problem.
	had := map[string][]*apiv1.WebSite{}
	for i, sv := range list {
		if sv.Source != "active" || sv.Transport != "tcp" {
			continue
		}
		for _, site := range at[place{sv.SpaceID, sv.IP, sv.Port}] {
			if i := slices.IndexFunc(had[site.GetName()], func(o *apiv1.WebSite) bool { return sameSite(o, site) }); i >= 0 {
				same := had[site.GetName()][i]
				same.AlsoAt = slices.Insert(same.AlsoAt, 0, &apiv1.WebSite_Address{Ip: sv.IP})
				continue
			}
			had[site.GetName()] = append(had[site.GetName()], site)
			d.Services[i].Sites = append(d.Services[i].Sites, site)
		}
	}
	return nil
}

func sameSite(a, b *apiv1.WebSite) bool {
	return a.GetSecure() == b.GetSecure() && a.GetNoSite() == b.GetNoSite() && a.GetStatus() == b.GetStatus() && a.GetTitle() == b.GetTitle() && a.GetLeadsTo() == b.GetLeadsTo() &&
		a.GetCertificateForAnother() == b.GetCertificateForAnother() && a.GetCertificateExpiresAt().AsTime().Equal(b.GetCertificateExpiresAt().AsTime())
}
