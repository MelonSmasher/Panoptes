package inventory

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// LockPictures orders inventory changes and individual choices before or after
// an installation-wide change. Take it before any device locks, even for
// observations that only turn out to merge devices during correlation.
func LockPictures(ctx context.Context, tx pgx.Tx, org identity.OrgID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(hashtextextended('pictures ' || $1, 0))`, org)
	return err
}

// LockPictureSettings excludes picture readers while the installation default changes.
func LockPictureSettings(ctx context.Context, tx pgx.Tx, org identity.OrgID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('pictures ' || $1, 0))`, org)
	return err
}

// DropPictures takes the pictures of its services with this protocol from a device, and the text in them. forgetUploads
// removes the files.
func DropPictures(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, protocol string) error {
	return DropPortPictures(ctx, tx, org, device, protocol, "", 0)
}

// DropPortPictures clears a port across all addresses. Zero means every port and space.
func DropPortPictures(ctx context.Context, tx pgx.Tx, org identity.OrgID, device identity.DeviceID, protocol, space string, port uint32) error {
	rows, _ := tx.Query(ctx, `SELECT address_space_id, ip, port, service FROM active_services WHERE org_id = $1 AND device_id IN `+family("$2")+`
		AND transport = 'tcp' AND protocol = $3 AND screenshot_id IS NOT NULL
		AND ($5::integer = 0 OR (address_space_id = $4 AND port = $5)) FOR UPDATE`, org, device, protocol, space, port)
	type shown struct {
		Space   string
		IP      netip.Addr
		Port    int32
		Service []byte
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[shown])
	if err != nil {
		return fmt.Errorf("results: looking for pictures: %w", err)
	}
	for _, l := range list {
		s := &enrichv1.Service{}
		if err := proto.Unmarshal(l.Service, s); err != nil {
			return fmt.Errorf("results: reading a service: %w", err)
		}
		s.Screenshot = nil
		b, err := proto.Marshal(s)
		if err != nil {
			return fmt.Errorf("results: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE active_services SET service = $5, screenshot_id = NULL WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = 'tcp' AND port = $4`,
			org, l.Space, l.IP, l.Port, b); err != nil {
			return fmt.Errorf("results: taking a picture away: %w", err)
		}
	}
	return nil
}

// ReconcilePictures runs after alias changes, including automatic merges. A refusal
// belongs to every part even if a later undo separates them again.
func (t *Tx) ReconcilePictures(ctx context.Context, device identity.DeviceID) error {
	for _, kind := range []string{"vnc", "camera"} {
		if _, err := t.Exec(ctx, `WITH refusal AS (
			SELECT said_by, said_at FROM picture_choices WHERE org_id = $1 AND device_id IN `+family("$2")+`
				AND kind = $3 AND NOT allowed ORDER BY said_at DESC, device_id LIMIT 1)
			INSERT INTO picture_choices (org_id, device_id, kind, allowed, said_by, said_at)
			SELECT $1, d.device_id, $3, false, r.said_by, r.said_at FROM devices d CROSS JOIN refusal r
			WHERE d.org_id = $1 AND d.device_id IN `+family("$2")+`
			ON CONFLICT (org_id, device_id, kind) DO UPDATE SET allowed = false, revision = DEFAULT,
				said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`, t.org, device, kind); err != nil {
			return err
		}
		var allowed bool
		if err := t.QueryRow(ctx, `SELECT bool_and(coalesce(c.allowed, s.allowed, false))
			FROM `+family("$2")+` AS part(id)
			LEFT JOIN picture_choices c ON c.org_id = $1 AND c.device_id = part.id AND c.kind = $3
			LEFT JOIN picture_settings s ON s.org_id = $1 AND s.kind = $3 AND $3 = 'camera'`, t.org, device, kind).Scan(&allowed); err != nil {
			return err
		}
		if !allowed {
			// An undecided part cancels grants without manufacturing a refusal.
			if _, err := t.Exec(ctx, `DELETE FROM picture_choices WHERE org_id = $1 AND device_id IN `+family("$2")+`
				AND kind = $3 AND allowed`, t.org, device, kind); err != nil {
				return err
			}
			protocol := kind
			if kind == "camera" {
				protocol = "rtsp"
			}
			if err := DropPictures(ctx, t, t.org, device, protocol); err != nil {
				return err
			}
		}
	}
	t.Touch(device)
	return nil
}
