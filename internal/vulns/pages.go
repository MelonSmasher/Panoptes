package vulns

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/vulns/learned"
)

// pagePiece is how many services with a page learnPages looks at in one transaction.
const pagePiece = 200

// learnPages gives the services that are stored the names of the applications on their pages. Whatever is looked at from now on
// gets them in package results. It's for the organizations that were last compared by older rules, so it's done once, and if it's
// interrupted, it begins again and finds less to do. It returns how many services have another name now.
func (e *Engine) learnPages(ctx context.Context) (int, error) {
	rows, _ := e.pool.Query(ctx, `SELECT org_id FROM organizations LEFT JOIN vuln_rules r USING (org_id) WHERE coalesce(r.rules, 0) < $1 ORDER BY 1`, e.rules)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[identity.OrgID])
	if err != nil {
		return 0, fmt.Errorf("vulns: whose pages to read again: %w", err)
	}
	total := 0
	for _, org := range orgs {
		for after := (*spot)(nil); ; {
			var n, read int
			if err := e.store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) (err error) {
				n, read, after, err = learnPiece(ctx, tx, org, after)
				return err
			}); err != nil {
				return total, fmt.Errorf("vulns: reading stored pages again: %w", err)
			}
			total += n
			if read < pagePiece {
				break
			}
		}
	}
	return total, nil
}

// spot is the key of a service within its organization.
type spot struct {
	Space     string
	IP        netip.Addr
	Transport string
	Port      int32
}

// learnPiece looks at the services after a spot, and returns how many have another name now, how many it has looked at, and the last.
func learnPiece(ctx context.Context, tx *inventory.Tx, org identity.OrgID, after *spot) (n, read int, last *spot, err error) {
	from := spot{IP: netip.IPv4Unspecified()}
	if after != nil {
		from = *after
	}
	rows, _ := tx.Query(ctx, `
		SELECT address_space_id, ip, transport, port FROM active_services
		WHERE org_id = $1 AND protocol = 'http' AND ($2 OR (address_space_id, ip, transport, port) > ($3, $4::inet, $5, $6))
		ORDER BY address_space_id, ip, transport, port LIMIT $7`, org, after == nil, from.Space, from.IP, from.Transport, from.Port, pagePiece)
	spots, err := pgx.CollectRows(rows, pgx.RowToStructByPos[spot])
	if err != nil || len(spots) == 0 {
		return 0, 0, after, err
	}
	last = &spots[len(spots)-1]
	type change struct {
		at     spot
		device string
		cpes   []string
		whole  []byte
	}
	var changes []change
	var places []string
	for _, at := range spots {
		var place, device string
		var cpes []string
		var whole []byte
		// Whoever has it locked is writing what a worker has just found, and gives it the name.
		err := tx.QueryRow(ctx, `
			SELECT vuln_place(s), coalesce(vuln_owner(s), ''), s.cpes, s.service FROM active_services s
			WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5 FOR UPDATE OF s SKIP LOCKED`,
			org, at.Space, at.IP, at.Transport, at.Port).Scan(&place, &device, &cpes, &whole)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return 0, 0, nil, err
		}
		s := &enrichv1.Service{}
		if proto.Unmarshal(whole, s) != nil {
			continue
		}
		names := slices.DeleteFunc(about.Default().Names(s.GetAbout()), func(name string) bool { return slices.Contains(cpes, name) })
		if len(names) == 0 {
			continue
		}
		s.Cpes = append(s.GetCpes(), names...)
		if whole, err = proto.Marshal(s); err != nil {
			return 0, 0, nil, err
		}
		changes, places = append(changes, change{at, device, s.GetCpes(), whole}), append(places, place)
	}
	if len(changes) == 0 {
		return 0, len(spots), last, nil
	}
	err = learned.Write(ctx, tx, string(org), places, func() error {
		for _, c := range changes {
			if _, err := tx.Exec(ctx, `UPDATE active_services SET cpes = $6, service = $7
				WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
				org, c.at.Space, c.at.IP, c.at.Transport, c.at.Port, c.cpes, c.whole); err != nil {
				return err
			}
			if c.device != "" {
				tx.Touch(identity.DeviceID(c.device)) // the search shows the names, too
			}
		}
		return nil
	})
	return len(changes), len(spots), last, err
}
