package api

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

// Take the organization lock before the caller, as for a merge or split.
func lockPictureCaller(ctx context.Context, all bool) func(pgx.Tx) error {
	lock := inventory.LockPictures
	if all {
		lock = inventory.LockPictureSettings
	}
	return func(tx pgx.Tx) error {
		if err := lock(ctx, tx, identity.OrgID(caller(ctx).orgID)); err != nil {
			return err
		}
		return lockCaller(ctx)(tx)
	}
}

// A merge or its undo may have changed who owns the requested ID while
// we waited. Never redirect a choice to the former owner.
func pictureDevice(ctx context.Context, tx pgx.Tx, org, requested string) (string, error) {
	id, err := resolve(ctx, tx, org, requested)
	if err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE org_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, org, id); err != nil {
		return "", err
	}
	now, err := resolve(ctx, tx, org, requested)
	if err != nil {
		return "", err
	}
	if now != id {
		return "", refuse(connect.CodeFailedPrecondition, "%s", scanning.ErrPictureDeviceChanged)
	}
	return id, nil
}

var cameraOutcomes = map[string]apiv1.CameraPictureOutcome{
	"seen": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_SEEN, "login": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_LOGIN,
	"no_stream": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_NO_STREAM, "no_decoder": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_NO_DECODER,
	"unknown_format": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_UNKNOWN_FORMAT, "failed": apiv1.CameraPictureOutcome_CAMERA_PICTURE_OUTCOME_FAILED,
}

// cameras returns how it stands with pictures of a device's cameras, or nil if there's nothing to say about that.
func (s scanService) cameras(ctx context.Context, q db.Querier, orgID, device string) (*apiv1.CameraPictures, error) {
	c, err := scanning.CamerasOf(ctx, q, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil || len(c.Ports)+len(c.Looks) == 0 && c.Said.By == "" {
		return nil, err
	}
	out := &apiv1.CameraPictures{Unavailable: !s.cfg.CameraPictures, Allowed: c.Allowed}
	if c.Said.By != "" {
		names, err := usernames(ctx, q, orgID, []string{c.Said.By})
		if err != nil {
			return nil, err
		}
		out.By, out.At = &apiv1.Named{Id: c.Said.By, Name: names[c.Said.By]}, timestamp(&c.Said.At)
	}
	for _, p := range c.Ports {
		out.Ports = append(out.Ports, uint32(p)) //nolint:gosec // a port
	}
	for _, l := range c.Looks {
		out.Looks = append(out.Looks, &apiv1.CameraLookResult{
			AddressSpace: &apiv1.Named{Id: l.SpaceID, Name: l.SpaceName}, Port: uint32(l.Port), Outcome: cameraOutcomes[l.Outcome], Codec: l.Codec, At: timestamp(&l.At), //nolint:gosec // likewise
		})
	}
	return out, nil
}

// AllowCameraPictures implements the service.
func (s scanService) AllowCameraPictures(ctx context.Context, req *connect.Request[apiv1.AllowCameraPicturesRequest]) (*connect.Response[apiv1.AllowCameraPicturesResponse], error) {
	who, r, resp := caller(ctx), req.Msg, &apiv1.AllowCameraPicturesResponse{}
	// Taking it back always works.
	if r.GetAllowed() && !s.cfg.CameraPictures {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", scanning.ErrNoCameras)
	}
	var id string
	if err := s.writeLockedAgain(ctx, lockPictureCaller(ctx, false), func(tx pgx.Tx) (err error) {
		if id, err = pictureDevice(ctx, tx, who.orgID, r.GetDeviceId()); err != nil {
			return err
		}
		// Asking once more a camera that wanted a login allows nothing new.
		if err := s.asksIf(ctx, r.GetAllowed() && !r.GetRetryOnly(), allowingCamera); err != nil {
			return err
		}
		var changed []identity.DeviceID
		if r.GetRetryOnly() && r.GetAllowed() {
			changed, err = scanning.RetryCamera(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id))
			if errors.Is(err, scanning.ErrCameraStopped) {
				return refuse(connect.CodeFailedPrecondition, "%s", err)
			}
		} else {
			changed, err = scanning.AllowCameras(ctx, tx, identity.OrgID(who.orgID), []identity.DeviceID{identity.DeviceID(id)}, r.GetAllowed(), who.id, s.now())
		}
		if errors.Is(err, scanning.ErrPictureDeviceChanged) {
			return refuse(connect.CodeFailedPrecondition, "%s", err)
		}
		if err != nil {
			return err
		}
		if resp.Cameras, err = s.cameras(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if len(changed) == 0 {
			leaveOut(ctx)
			return nil
		}
		if err := reindex(ctx, tx, who.orgID, `d.device_id = $2`, id); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		action := "device.camera_pictures_off"
		if r.GetAllowed() {
			action = "device.camera_pictures_on"
		}
		return s.record(ctx, tx, logged{action, id, name, nil})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "said whether pictures of a camera may be taken", "device", id, "allowed", r.GetAllowed(), "by", who.id)
	return connect.NewResponse(resp), nil
}

func (s scanService) pictureSettings(ctx context.Context, q db.Querier, orgID string) (*apiv1.PictureSettings, error) {
	c, err := scanning.CamerasOfAll(ctx, q, identity.OrgID(orgID))
	if err != nil {
		return nil, err
	}
	out := &apiv1.PictureSettings{CamerasAllowed: c.Allowed, CamerasUnavailable: !s.cfg.CameraPictures}
	if c.By != "" {
		names, err := usernames(ctx, q, orgID, []string{c.By})
		if err != nil {
			return nil, err
		}
		out.By, out.At = &apiv1.Named{Id: c.By, Name: names[c.By]}, timestamp(&c.At)
	}
	return out, nil
}

// GetPictureSettings implements the service.
func (s scanService) GetPictureSettings(ctx context.Context, _ *connect.Request[apiv1.GetPictureSettingsRequest]) (*connect.Response[apiv1.GetPictureSettingsResponse], error) {
	settings, err := s.pictureSettings(ctx, s.pool, caller(ctx).orgID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetPictureSettingsResponse{Settings: settings}), nil
}

// UpdatePictureSettings implements the service.
func (s scanService) UpdatePictureSettings(ctx context.Context, req *connect.Request[apiv1.UpdatePictureSettingsRequest]) (*connect.Response[apiv1.UpdatePictureSettingsResponse], error) {
	who, allowed, resp := caller(ctx), req.Msg.GetCamerasAllowed(), &apiv1.UpdatePictureSettingsResponse{}
	if allowed && !s.cfg.CameraPictures {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", scanning.ErrNoCameras)
	}
	if err := s.writeLockedAgain(ctx, lockPictureCaller(ctx, true), func(tx pgx.Tx) error {
		if err := s.asksIf(ctx, allowed, allowingCameras); err != nil {
			return err
		}
		changed, gone, err := scanning.AllowAllCameras(ctx, tx, identity.OrgID(who.orgID), allowed, who.id, s.now())
		if err != nil {
			return err
		}
		if resp.Settings, err = s.pictureSettings(ctx, tx, who.orgID); err != nil {
			return err
		}
		if !changed {
			leaveOut(ctx)
			return nil
		}
		var ids []string
		for _, d := range gone {
			ids = append(ids, string(d))
		}
		if err := reindex(ctx, tx, who.orgID, `d.device_id = ANY (string_to_array($2, ' '))`, strings.Join(ids, " ")); err != nil { // no ID has a space
			return err
		}
		action := "camera_pictures.off"
		if allowed {
			action = "camera_pictures.on"
		}
		return s.record(ctx, tx, logged{action, "cameras", "Pictures of cameras", nil})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "said whether pictures of cameras may be taken", "allowed", allowed, "by", who.id)
	return connect.NewResponse(resp), nil
}
