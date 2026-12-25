package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// widestConvention is how many bits a block has at least. With fewer, a good part of all phones would be
	// in it.
	widestConvention = 16
	maxConventions   = 200
)

func listConventions(ctx context.Context, q db.Querier, orgID string) ([]*apiv1.MacConvention, error) {
	var all []*apiv1.MacConvention
	for _, b := range identity.BuiltInConventions() {
		all = append(all, &apiv1.MacConvention{Prefix: b.Prefix.String(), Note: b.Whose, BuiltIn: true})
	}
	rows, _ := q.Query(ctx, `SELECT prefix, note, created_at FROM mac_conventions WHERE org_id = $1 ORDER BY prefix COLLATE "C"`, orgID)
	own, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.MacConvention, error) {
		c := &apiv1.MacConvention{}
		var created time.Time
		err := row.Scan(&c.Prefix, &c.Note, &created)
		c.CreatedAt = timestamp(&created)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the conventions for MAC addresses: %w", err)
	}
	return append(all, own...), nil
}

// AddMacConvention implements the service.
func (s settingsService) AddMacConvention(ctx context.Context, req *connect.Request[apiv1.AddMacConventionRequest]) (*connect.Response[apiv1.AddMacConventionResponse], error) {
	who, typed := caller(ctx), strings.TrimSpace(req.Msg.GetPrefix())
	p, err := identity.ParseMACPrefix(typed)
	switch {
	case err != nil:
		return nil, refuse(connect.CodeInvalidArgument, "%q isn't the beginning of a MAC address, such as 02:00:5e", cut(typed))
	case p.Bits() < widestConvention:
		return nil, refuse(connect.CodeInvalidArgument, "%s is too short: phones make up addresses that begin like that. It takes at least two bytes", p)
	case !p.Local():
		return nil, refuse(connect.CodeInvalidArgument, "%s needs no entry: only addresses whose second digit is 2, 6, a or e are ever taken for randomized", p)
	}
	for _, b := range identity.BuiltInConventions() {
		if b.Prefix.Covers(p) {
			return nil, refuse(connect.CodeAlreadyExists, "%s is known already: %s", b.Prefix, b.Whose)
		}
	}
	note, err := checkNote(req.Msg.GetNote())
	if err != nil {
		return nil, err
	}
	c := &apiv1.MacConvention{Prefix: p.String(), Note: note}
	err = s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		all, err := listConventions(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		if len(all) >= maxConventions {
			return refuse(connect.CodeFailedPrecondition, "there are %d of them already; remove some first", len(all))
		}
		if slices.ContainsFunc(all, func(o *apiv1.MacConvention) bool { return o.GetPrefix() == c.GetPrefix() }) {
			return refuse(connect.CodeAlreadyExists, "%s is there already", p)
		}
		var created time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO mac_conventions (org_id, prefix, note) VALUES ($1, $2, $3) RETURNING created_at`, who.orgID, c.GetPrefix(), note).Scan(&created); err != nil {
			return fmt.Errorf("adding a convention for MAC addresses: %w", err)
		}
		c.CreatedAt = timestamp(&created)
		return s.record(ctx, tx, logged{"mac_convention.added", c.GetPrefix(), c.GetPrefix(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "added a convention for MAC addresses", "prefix", c.GetPrefix(), "by", who.id)
	return connect.NewResponse(&apiv1.AddMacConventionResponse{MacConvention: c}), nil
}

// RemoveMacConvention implements the service.
func (s settingsService) RemoveMacConvention(ctx context.Context, req *connect.Request[apiv1.RemoveMacConventionRequest]) (*connect.Response[apiv1.RemoveMacConventionResponse], error) {
	who, prefix := caller(ctx), req.Msg.GetPrefix()
	if p, err := identity.ParseMACPrefix(strings.TrimSpace(prefix)); err == nil {
		prefix = p.String()
	}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		gone, err := tx.Exec(ctx, `DELETE FROM mac_conventions WHERE org_id = $1 AND prefix = $2`, who.orgID, prefix)
		if err != nil {
			return fmt.Errorf("removing a convention for MAC addresses: %w", err)
		}
		if gone.RowsAffected() == 0 {
			return refuse(connect.CodeNotFound, "%q isn't in the list", cut(prefix))
		}
		return s.record(ctx, tx, logged{"mac_convention.removed", prefix, prefix, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed a convention for MAC addresses", "prefix", prefix, "by", who.id)
	return connect.NewResponse(&apiv1.RemoveMacConventionResponse{}), nil
}
