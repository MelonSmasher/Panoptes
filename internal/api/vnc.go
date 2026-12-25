package api

import (
	"context"
	"errors"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

var vncOutcomes = map[string]apiv1.VncOutcome{
	"seen": apiv1.VncOutcome_VNC_OUTCOME_SEEN, "password": apiv1.VncOutcome_VNC_OUTCOME_PASSWORD,
	"turned_away": apiv1.VncOutcome_VNC_OUTCOME_TURNED_AWAY, "failed": apiv1.VncOutcome_VNC_OUTCOME_FAILED,
}

// vnc returns how it stands with pictures of a device's VNC screens, or nil if there's nothing to say about that.
func (s scanService) vnc(ctx context.Context, q db.Querier, orgID, device string) (*apiv1.VncPictures, error) {
	v, err := scanning.ScreensOf(ctx, q, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil || len(v.Ports)+len(v.Looks) == 0 && v.By == "" {
		return nil, err
	}
	out := &apiv1.VncPictures{Unavailable: !s.cfg.VNCPictures, Allowed: v.Allowed}
	if v.By != "" {
		names, err := usernames(ctx, q, orgID, []string{v.By})
		if err != nil {
			return nil, err
		}
		out.By, out.At = &apiv1.Named{Id: v.By, Name: names[v.By]}, timestamp(&v.At)
	}
	for _, p := range v.Ports {
		out.Ports = append(out.Ports, uint32(p)) //nolint:gosec // a port
	}
	for _, l := range v.Looks {
		out.Looks = append(out.Looks, &apiv1.VncLook{
			AddressSpace: &apiv1.Named{Id: l.SpaceID, Name: l.SpaceName}, Port: uint32(l.Port), Outcome: vncOutcomes[l.Outcome], Reason: l.Reason, //nolint:gosec // likewise
			Width: uint32(l.Width), Height: uint32(l.Height), At: timestamp(&l.At), Gone: l.Gone, //nolint:gosec // two bytes each
		})
	}
	return out, nil
}

// What somebody does who has to confirm who they are for it: a picture can show what's meant for nobody else, such as a
// password on a screen, and a look can end the server or disconnect whoever is watching. Turning them off never asks.
const (
	allowingScreen  = "allowing pictures of a screen"
	allowingCamera  = "allowing pictures of a camera"
	allowingCameras = "allowing pictures of all cameras"
)

// AllowVncPictures implements the service.
func (s scanService) AllowVncPictures(ctx context.Context, req *connect.Request[apiv1.AllowVncPicturesRequest]) (*connect.Response[apiv1.AllowVncPicturesResponse], error) {
	who, r, resp := caller(ctx), req.Msg, &apiv1.AllowVncPicturesResponse{}
	// Taking it back always works.
	if r.GetAllowed() && !s.cfg.VNCPictures {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", scanning.ErrNoScreens)
	}
	var id string
	if err := s.writeLockedAgain(ctx, lockPictureCaller(ctx, false), func(tx pgx.Tx) (err error) {
		if id, err = pictureDevice(ctx, tx, who.orgID, r.GetDeviceId()); err != nil {
			return err
		}
		if err := s.asksIf(ctx, r.GetAllowed(), allowingScreen); err != nil {
			return err
		}
		changed, err := scanning.AllowScreens(ctx, tx, identity.OrgID(who.orgID), []identity.DeviceID{identity.DeviceID(id)}, r.GetAllowed(), who.id, s.now())
		if errors.Is(err, scanning.ErrPictureDeviceChanged) {
			return refuse(connect.CodeFailedPrecondition, "%s", err)
		}
		if err != nil {
			return err
		}
		if resp.Vnc, err = s.vnc(ctx, tx, who.orgID, id); err != nil {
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
		action := "device.vnc_pictures_off"
		if r.GetAllowed() {
			action = "device.vnc_pictures_on"
		}
		return s.record(ctx, tx, logged{action, id, name, nil})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "said whether pictures of a VNC screen may be taken", "device", id, "allowed", r.GetAllowed(), "by", who.id)
	return connect.NewResponse(resp), nil
}
