package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/results/commonports"
)

// maxCommonPorts is for each transport.
const maxCommonPorts = 1000

// listCommonPorts returns the list for every site, and then those of sites with one of their own.
func listCommonPorts(ctx context.Context, q db.Querier, orgID string) ([]*apiv1.CommonPorts, error) {
	fail := func(err error) ([]*apiv1.CommonPorts, error) { return nil, fmt.Errorf("listing common ports: %w", err) }
	all := &apiv1.CommonPorts{}
	err := q.QueryRow(ctx, `SELECT tcp, udp FROM common_ports WHERE org_id = $1`, orgID).Scan(&all.Tcp, &all.Udp)
	if errors.Is(err, pgx.ErrNoRows) {
		d := commonports.Default()
		all, err = &apiv1.CommonPorts{Tcp: unsigned(d.TCP), Udp: unsigned(d.UDP), BuiltIn: true}, nil
	}
	if err != nil {
		return fail(err)
	}
	rows, err := q.Query(ctx, `
		SELECT s.site_id, s.name, p.tcp, p.udp FROM site_common_ports p JOIN sites s USING (org_id, site_id)
		WHERE p.org_id = $1 ORDER BY lower(s.name), s.site_id`, orgID)
	if err != nil {
		return fail(err)
	}
	sites, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.CommonPorts, error) {
		p := &apiv1.CommonPorts{Site: &apiv1.Named{}}
		return p, row.Scan(&p.Site.Id, &p.Site.Name, &p.Tcp, &p.Udp)
	})
	if err != nil {
		return fail(err)
	}
	list := append([]*apiv1.CommonPorts{all}, sites...)
	for _, p := range list {
		p.Revision = revisionOf(p.GetTcp(), p.GetUdp(), p.GetBuiltIn())
	}
	return list, nil
}

func unsigned(ports []int32) []uint32 {
	var out []uint32
	for _, p := range ports {
		out = append(out, uint32(p)) //nolint:gosec // a port
	}
	return out
}

// checkPorts puts a list in order, with every port once.
func checkPorts(ports []uint32) ([]int32, error) {
	out := []int32{}
	for _, p := range ports {
		if p < 1 || p > math.MaxUint16 {
			return nil, refuse(connect.CodeInvalidArgument, "%d isn't a port; they go from 1 to 65535", p)
		}
		out = append(out, int32(p)) //nolint:gosec // just checked
	}
	slices.Sort(out)
	if out = slices.Compact(out); len(out) > maxCommonPorts {
		return nil, refuse(connect.CodeInvalidArgument, "a list can have up to %d ports", maxCommonPorts)
	}
	return out, nil
}

// SetCommonPorts implements the service.
func (s settingsService) SetCommonPorts(ctx context.Context, req *connect.Request[apiv1.SetCommonPortsRequest]) (*connect.Response[apiv1.SetCommonPortsResponse], error) {
	who, r := caller(ctx), req.Msg
	tcp, err := checkPorts(r.GetTcp())
	if err != nil {
		return nil, err
	}
	udp, err := checkPorts(r.GetUdp())
	if err != nil {
		return nil, err
	}
	if r.GetReset_() && len(tcp)+len(udp) > 0 {
		return nil, refuse(connect.CodeInvalidArgument, "either set a list or take it away")
	}
	err = s.write(ctx, func(tx pgx.Tx) error {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		if r.GetSiteId() != "" {
			site, err := tx.Exec(ctx, `SELECT FROM sites WHERE org_id = $1 AND site_id = $2 FOR KEY SHARE`, who.orgID, r.GetSiteId())
			if err != nil {
				return err
			}
			if site.RowsAffected() == 0 {
				return errNoSite
			}
		}
		lists, err := listCommonPorts(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		is := noneYet
		for _, p := range lists {
			if p.GetSite().GetId() == r.GetSiteId() {
				is = p.GetRevision()
			}
		}
		if err := unchanged(r.GetRevision(), is); err != nil {
			return err
		}
		if err := s.recordPorts(ctx, tx, who.orgID, r.GetSiteId(), !r.GetReset_(), tcp, udp); err != nil {
			return err
		}
		if r.GetSiteId() == "" {
			if r.GetReset_() {
				_, err := tx.Exec(ctx, `DELETE FROM common_ports WHERE org_id = $1`, who.orgID)
				return err
			}
			_, err := tx.Exec(ctx, `
				INSERT INTO common_ports (org_id, tcp, udp, updated_at) VALUES ($1, $2, $3, $4)
				ON CONFLICT (org_id) DO UPDATE SET tcp = $2, udp = $3, updated_at = $4`, who.orgID, tcp, udp, s.now())
			return err
		}
		if r.GetReset_() {
			_, err := tx.Exec(ctx, `DELETE FROM site_common_ports WHERE org_id = $1 AND site_id = $2`, who.orgID, r.GetSiteId())
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO site_common_ports (org_id, site_id, tcp, udp, updated_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, site_id) DO UPDATE SET tcp = $3, udp = $4, updated_at = $5`, who.orgID, r.GetSiteId(), tcp, udp, s.now())
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("setting the common ports: %w", err)
	}
	s.log.InfoContext(ctx, "changed which ports are common", "site", r.GetSiteId(), "reset", r.GetReset_(), "by", who.id)
	return connect.NewResponse(&apiv1.SetCommonPortsResponse{}), nil
}

// recordPorts writes down that which ports are common is about to change, for a site or for all of them. own
// means that there's going to be a list, and not only what applies without one.
func (s *Server) recordPorts(ctx context.Context, tx pgx.Tx, orgID, siteID string, own bool, tcp, udp []int32) error {
	var name string
	var wasOwn bool
	var wasTCP, wasUDP []int32
	if err := tx.QueryRow(ctx, `
		SELECT coalesce((SELECT name FROM sites WHERE org_id = $1 AND site_id = $2), ''),
			EXISTS (SELECT 1 FROM common_ports WHERE org_id = $1 AND $2 = '' UNION ALL SELECT 1 FROM site_common_ports WHERE org_id = $1 AND site_id = $2),
			coalesce(CASE WHEN $2 = '' THEN (SELECT tcp FROM common_ports WHERE org_id = $1) ELSE (SELECT tcp FROM site_common_ports WHERE org_id = $1 AND site_id = $2) END, '{}'),
			coalesce(CASE WHEN $2 = '' THEN (SELECT udp FROM common_ports WHERE org_id = $1) ELSE (SELECT udp FROM site_common_ports WHERE org_id = $1 AND site_id = $2) END, '{}')`,
		orgID, siteID).Scan(&name, &wasOwn, &wasTCP, &wasUDP); err != nil {
		return fmt.Errorf("reading which ports are common: %w", err)
	}
	about := func(own bool, tcp, udp []int32) facts {
		f := facts{"tcp": listOf{}, "udp": listOf{}, "own_list": yesOrNo(own)}
		for _, p := range tcp {
			f["tcp"] = append(f["tcp"].(listOf), number(p))
		}
		for _, p := range udp {
			f["udp"] = append(f["udp"].(listOf), number(p))
		}
		return f
	}
	return s.recordChange(ctx, tx, "site.common_ports_changed", siteID, name, about(wasOwn, wasTCP, wasUDP), about(own, tcp, udp))
}
