package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

var errDeletingIsOff = refuse(connect.CodeFailedPrecondition, "deleting devices is turned off here")

var errInSettings = refuse(connect.CodeFailedPrecondition, "this is a network device in the settings. Remove it there first")

// hereLately is how long after it was last seen a device that's deleted will probably be back.
const hereLately = 24 * time.Hour

// PreviewDeletion implements the service.
func (s deviceService) PreviewDeletion(ctx context.Context, req *connect.Request[apiv1.PreviewDeletionRequest]) (*connect.Response[apiv1.PreviewDeletionResponse], error) {
	org := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, org, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.PreviewDeletionResponse{Device: &apiv1.Named{Id: id}}
	if _, on, err := deletion.Allowed(ctx, s.pool, org); err != nil {
		return nil, err
	} else if !on {
		return nil, errDeletingIsOff
	}
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var first, last time.Time
		if err := tx.QueryRow(ctx, `SELECT first_seen, last_seen, EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = d.org_id AND i.device_id = ANY(p.ids)), EXISTS (SELECT FROM locations l WHERE l.org_id=d.org_id AND l.switch_device_id=ANY(p.ids)),
				ARRAY(SELECT DISTINCT label FROM (
                    SELECT concat_ws(' · ',mac::text,nullif(address_space_id,'')) AS label FROM device_macs WHERE org_id=d.org_id AND device_id=ANY(p.ids)
                    UNION ALL SELECT concat_ws(' · ',host(ip),address_space_id) FROM bindings WHERE org_id=d.org_id AND device_id=ANY(p.ids)
                    UNION ALL SELECT concat_ws(' · ',host(ip),address_space_id) FROM binding_history WHERE org_id=d.org_id AND device_id=ANY(p.ids)
                ) owned ORDER BY label), deletion_revision(d.org_id,d.device_id), array_remove(p.ids, d.device_id), would_return(d.org_id, p.ids), (SELECT count(*) FROM (
                    SELECT screenshot_id FROM active_services WHERE org_id=d.org_id AND device_id=ANY(p.ids)
                    UNION SELECT unnest(ARRAY[screenshot_id,before_shot_id,other_shot_id]) FROM web_pages WHERE org_id=d.org_id AND device_id=ANY(p.ids)
                ) pictures WHERE screenshot_id IS NOT NULL),
				(SELECT count(DISTINCT (b.address_space_id, b.ip)) FROM (SELECT address_space_id, ip FROM bindings WHERE org_id = d.org_id AND device_id = ANY (p.ids)
					UNION SELECT address_space_id, ip FROM binding_history WHERE org_id = d.org_id AND device_id = ANY (p.ids)) b)
			FROM devices d, LATERAL (SELECT device_parts(d.org_id, d.device_id) AS ids) p WHERE d.org_id = $1 AND d.device_id = $2`, org, id).Scan(&first, &last, &resp.InSettings, &resp.InUse, &resp.OwnedAddresses, &resp.OwnershipRevision, &resp.PartIds, &resp.Returns, &resp.Screenshots, &resp.Addresses); err != nil {
			return fmt.Errorf("reading a device: %w", err)
		}
		if err := tx.QueryRow(ctx, `SELECT `+deletion.InSettingsNow, org, append([]string{id}, resp.GetPartIds()...)).Scan(&resp.InSettings); err != nil {
			return fmt.Errorf("looking whether a device is in the settings: %w", err)
		}
		resp.FirstSeenAt, resp.LastSeenAt, resp.HereLately = timestamp(&first), timestamp(&last), s.now().Sub(last) < hereLately
		if resp.Device.Name, err = deviceNamed(ctx, tx, org, id); err != nil {
			return err
		}
		for _, part := range resp.GetPartIds() {
			name, err := deviceNamed(ctx, tx, org, part)
			if err != nil {
				return err
			}
			resp.Parts = append(resp.Parts, &apiv1.Named{Id: part, Name: name})
		}
		rows, err := deletion.Count(ctx, tx, org, []string{id})
		if err != nil {
			return err
		}
		for _, r := range rows {
			n := uint64(r.Rows) //nolint:gosec // it's a count
			if r.Fate == deletion.Goes {
				resp.Rows += n
			}
			switch r.Table {
			case "active_services", "passive_services":
				resp.Services += n
			case "events":
				resp.Events += n
			case "alerts":
				resp.Alerts += n
			}
		}
		mentions, err := deletion.Mentions(ctx, tx, org, append([]string{id}, resp.GetPartIds()...))
		resp.Mentions = uint64(mentions) //nolint:gosec // it's a count
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// DeleteDevice implements the service. The database looks for itself whether that's an administrator, and whether the device
// may go.
func (s deviceService) DeleteDevice(ctx context.Context, req *connect.Request[apiv1.DeleteDeviceRequest]) (*connect.Response[apiv1.DeleteDeviceResponse], error) {
	who := caller(ctx)
	id := req.Msg.GetDeviceId()
	remove := func(tx pgx.Tx) error {
		var first, last time.Time
		if err := tx.QueryRow(ctx, `SELECT first_seen, last_seen FROM devices WHERE org_id = $1 AND device_id = $2`, who.orgID, id).Scan(&first, &last); errors.Is(err, pgx.ErrNoRows) {
			return noDevice(id)
		} else if err != nil {
			return fmt.Errorf("reading a device: %w", err)
		}
		var hadSingle bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM single_approvals sa
			WHERE sa.org_id = $1 AND (sa.device_id = $2 OR sa.device_id = ANY($3)
				OR sa.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))
		)`, who.orgID, id, req.Msg.GetPartIds()).Scan(&hadSingle); err != nil {
			return fmt.Errorf("checking single-device approvals before deletion: %w", err)
		}
		if _, on, err := deletion.Allowed(ctx, tx, who.orgID); err != nil {
			return err
		} else if !on {
			return errDeletingIsOff
		}
		eyes, ok, err := deletion.LetGo(ctx, tx, who.orgID, id, who.id, s.now(), true)
		if err != nil {
			return err
		} else if !ok {
			return errInSettings
		}
		why, err := deletion.Delete(ctx, tx, deletion.Order{Org: who.orgID, Device: id, How: deletion.ByHand, By: who.id, Revision: &req.Msg.OwnershipRevision, Parts: append([]string{}, req.Msg.GetPartIds()...)})
		if err != nil {
			return err
		}
		switch why {
		case "":
		case deletion.Unknown:
			return refuse(connect.CodeFailedPrecondition, "this device is a part of another one now, or somebody else has just deleted it")
		case deletion.Off:
			return errDeletingIsOff
		case deletion.Changed:
			return refuse(connect.CodeFailedPrecondition, "The device or its addresses have changed. Look at what would go once more")
		case deletion.InUse:
			return refuse(connect.CodeFailedPrecondition, "this was a switch, and devices still count as plugged in there. Try again in a few minutes")
		case deletion.InSettings:
			return errInSettings
		default:
			return refuse(connect.CodePermissionDenied, "the database didn't let this device go: %s", why)
		}
		// Tell eyes after deletion.Delete so deleting and devices are locked before eyes and infrastructure_snmp (lock_order.go).
		if err := s.tellEyes(ctx, tx, who.orgID, eyes...); err != nil {
			return err
		}
		if hadSingle {
			// single_refresh already marked eyes.config_incomplete_since = now(); wake Finisher after commit.
			if _, err := tx.Exec(ctx, `SELECT pg_notify('eye_config_incomplete', '')`); err != nil {
				return fmt.Errorf("waking config finisher after single-device deletion: %w", err)
			}
		}
		// Its name can have the end of its MAC address in it, and the log stays for years.
		return s.record(ctx, tx, logged{"device.deleted", id, "", compare(nil, facts{"first_seen": first.UTC().Format(time.DateOnly), "last_seen": last.UTC().Format(time.DateOnly)})})
	}
	var err error
	// The lock of the pictures comes before that of the settings, as for a merge or a split. The other way round, those two could wait for each other.
	for range deletion.Attempts {
		if err = s.writeLocked(ctx, lockPictureCaller(ctx, false), remove); !deletion.Retry(err) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	s.whoseSoon() // of another one that had its MAC address, too
	// Before anybody hears that it's done: a restore right after that mustn't bring it back. If this fails, the device is deleted
	// all the same, and ingest tries it again every few minutes.
	stays, err := deletion.Journal{Dir: s.cfg.Deletions}.Write(ctx, s.pool, who.orgID, id)
	if err != nil && s.cfg.Deletions != "" {
		s.log.ErrorContext(ctx, "couldn't note down outside of the database that a device was deleted, so a restore would bring it back", "error", err)
	}
	s.syncDeletedGear(ctx, who.orgID)
	return connect.NewResponse(&apiv1.DeleteDeviceResponse{StaysDeleted: stays, JournalFailed: err != nil}), nil
}

// syncDeletedGear writes the organization's deleted_gear snapshot next to the deletion journal so a restore puts it back.
func (s *Server) syncDeletedGear(ctx context.Context, orgID string) {
	if s.cfg.Deletions == "" {
		return
	}
	if err := (deletion.Journal{Dir: s.cfg.Deletions}).SyncGear(ctx, s.pool, orgID); err != nil {
		s.log.ErrorContext(ctx, "couldn't note down deleted network gear outside of the database, so a restore could read it again", "org", orgID, "error", err)
	}
}
