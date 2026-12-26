package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

type scanService struct{ *Server }

var scanStates = map[scanning.State]apiv1.ScanState{
	scanning.Planned: apiv1.ScanState_SCAN_STATE_PLANNED, scanning.Underway: apiv1.ScanState_SCAN_STATE_UNDERWAY, scanning.Off: apiv1.ScanState_SCAN_STATE_OFF,
	scanning.NoAddress: apiv1.ScanState_SCAN_STATE_NO_ADDRESS, scanning.Excluded: apiv1.ScanState_SCAN_STATE_EXCLUDED, scanning.NoWorker: apiv1.ScanState_SCAN_STATE_NO_WORKER, scanning.NoWorkerAtSite: apiv1.ScanState_SCAN_STATE_NO_WORKER_AT_SITE,
	scanning.Unsettled: apiv1.ScanState_SCAN_STATE_UNSETTLED, scanning.NotOurs: apiv1.ScanState_SCAN_STATE_NOT_OURS,
	scanning.TooFar: apiv1.ScanState_SCAN_STATE_TOO_FAR, scanning.RangeOff: apiv1.ScanState_SCAN_STATE_RANGE_OFF, scanning.Visiting: apiv1.ScanState_SCAN_STATE_VISITING,
}

var scanOutcomes = map[string]apiv1.ScanOutcome{
	"complete": apiv1.ScanOutcome_SCAN_OUTCOME_COMPLETE, "cut_short": apiv1.ScanOutcome_SCAN_OUTCOME_CUT_SHORT, "refused": apiv1.ScanOutcome_SCAN_OUTCOME_REFUSED,
	"cancelled": apiv1.ScanOutcome_SCAN_OUTCOME_CANCELLED,
}

var withheld = map[scanning.Withheld]apiv1.Withheld_Reason{
	scanning.WithheldMachine: apiv1.Withheld_REASON_MACHINE, scanning.WithheldUnclassified: apiv1.Withheld_REASON_UNCLASSIFIED,
	scanning.WithheldAddress: apiv1.Withheld_REASON_ADDRESS, scanning.WithheldPorts: apiv1.Withheld_REASON_PORTS,
}

var scanRefusals = map[scanning.Why]apiv1.ScanRefusal{
	scanning.RefusedExcluded: apiv1.ScanRefusal_SCAN_REFUSAL_EXCLUDED, scanning.RefusedForbidden: apiv1.ScanRefusal_SCAN_REFUSAL_FORBIDDEN,
	scanning.RefusedUnreachable: apiv1.ScanRefusal_SCAN_REFUSAL_UNREACHABLE, scanning.RefusedTooFar: apiv1.ScanRefusal_SCAN_REFUSAL_TOO_FAR,
	scanning.RefusedGuarded: apiv1.ScanRefusal_SCAN_REFUSAL_GUARDED,
}

func (s scanService) scans(ctx context.Context, q db.Querier, orgID, device string) ([]*apiv1.DeviceScan, error) {
	list, err := scanning.Scans(ctx, q, identity.OrgID(orgID), identity.DeviceID(device), s.now())
	if err != nil {
		return nil, err
	}
	var out []*apiv1.DeviceScan
	for _, l := range list {
		d := &apiv1.DeviceScan{
			AddressSpace: &apiv1.Named{Id: l.SpaceID, Name: l.SpaceName}, State: scanStates[l.State], DueAt: timestamp(&l.Due), Again: l.Again, Cancelled: l.Cancelled,
			LastFinishedAt: timestamp(&l.Finished), LastOutcome: scanOutcomes[l.Outcome], LastSilent: l.Silent, LastCancelled: l.LastCancelled,
			StoppedAnswering: uint32(max(l.Stopped, 0)), //nolint:gosec // it counts scans
		}
		for _, f := range l.Refused {
			d.LastRefused = append(d.LastRefused, &apiv1.RefusedAddress{Ip: f.IP.String(), Reason: scanRefusals[f.Why]})
		}
		if l.Withheld != "" {
			d.Withheld = &apiv1.Withheld{Reason: withheld[l.Withheld]}
			if l.WithheldIP != nil {
				d.Withheld.Ip = l.WithheldIP.Unmap().String()
			}
		}
		if l.WorkerID != "" {
			d.LastWorker = &apiv1.Named{Id: l.WorkerID, Name: l.WorkerName}
		}
		if !l.AwaySince.IsZero() {
			d.WaitsFor, d.WaitsSince = &apiv1.Named{Id: l.AwayID, Name: l.AwayName}, timestamp(&l.AwaySince)
		}
		if l.WaitsForGuard {
			d.WaitsFor, d.WaitsForGuard = &apiv1.Named{Id: l.AwayID, Name: l.AwayName}, true
		}
		for _, e := range l.Elsewhere {
			a := &apiv1.AddressElsewhere{Ip: e.IP.Unmap().String()}
			if e.SiteID != "" {
				a.Site = &apiv1.Named{Id: e.SiteID, Name: e.SiteName}
			}
			d.Elsewhere = append(d.Elsewhere, a)
		}
		if l.NobodyAtID != "" {
			d.NobodyAt = &apiv1.Named{Id: l.NobodyAtID, Name: l.NobodyAtName}
		}
		whyNoRound := string(l.Block.WhyNot)
		if l.Block.WhyNot == scanning.BlockWhyRangeStopped {
			// Somebody may have wanted it that way, and that isn't the same as devices that had trouble.
			if off, err := scanning.SwitchedOff(ctx, q, identity.OrgID(orgID), identity.DeviceID(device), l.SpaceID); err != nil {
				return nil, err
			} else if off {
				whyNoRound = "range_off"
			}
		}
		b := &apiv1.BlockCoverage{
			Enabled:       l.Block.Enabled,
			TriedPorts:    uint32(max(l.Block.TriedPorts, 0)), //nolint:gosec // 0..65535
			TotalPorts:    uint32(max(l.Block.TotalPorts, 0)), //nolint:gosec // 65535
			Complete:      l.Block.Complete,
			Unchecked:     l.Block.Unchecked,
			WhyNot:        whyNoRound,
			ManualRunning: l.Block.ManualRunning,
			UdpAsked:      uint32(max(l.Block.UDPAsked, 0)), //nolint:gosec // small count
			MayAllow:      l.Block.MayAllow,
		}
		if !l.Block.LastRoundEnded.IsZero() {
			b.LastRoundEndedAt = timestamp(&l.Block.LastRoundEnded)
		}
		if !l.Block.EstimatedDone.IsZero() {
			b.EstimatedDoneAt = timestamp(&l.Block.EstimatedDone)
		}
		if l.Block.TargetIP != nil {
			b.TargetIp = l.Block.TargetIP.String()
		}
		if l.Block.BlockerID != "" {
			b.Blocker = &apiv1.Named{Id: l.Block.BlockerID, Name: l.Block.BlockerName}
		}
		d.Blocks = b
		out = append(out, d)
	}
	return out, nil
}

func (s scanService) settings(ctx context.Context, q db.Querier, orgID, device string) (*apiv1.ScanSettings, error) {
	c, err := scanning.SettingsOf(ctx, q, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil {
		return nil, err
	}
	hours := uint32((c.Every + time.Hour - 1) / time.Hour) //nolint:gosec // at most 90 days
	return &apiv1.ScanSettings{Off: c.Off, EveryHours: hours, AllPorts: c.Full}, nil
}

// GetDeviceScans implements the service.
func (s scanService) GetDeviceScans(ctx context.Context, req *connect.Request[apiv1.GetDeviceScansRequest]) (*connect.Response[apiv1.GetDeviceScansResponse], error) {
	who, resp := caller(ctx), &apiv1.GetDeviceScansResponse{}
	id, err := resolve(ctx, s.pool, who.orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	if resp.Settings, err = s.settings(ctx, s.pool, who.orgID, id); err != nil {
		return nil, err
	}
	resp.SettingsRevision = revisionOf(resp.GetSettings())
	if resp.Scans, err = s.scans(ctx, s.pool, who.orgID, id); err != nil {
		return nil, err
	}
	if err := s.inPlace(ctx, resp, who.orgID, id); err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// inPlace fills in which ports may be answered by something in between, and what else is known of single ones.
func (s scanService) inPlace(ctx context.Context, resp *apiv1.GetDeviceScansResponse, orgID, device string) error {
	list, err := scanning.AnswersInPlace(ctx, s.pool, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil {
		return err
	}
	for _, a := range list {
		resp.AnsweredInPlace = append(resp.AnsweredInPlace, &apiv1.AnsweredInPlace{
			AddressSpace: &apiv1.Named{Id: a.SpaceID, Name: a.SpaceName}, Ip: a.IP.String(), Transport: a.Transport, Port: uint32(a.Port), Protocol: a.Protocol, //nolint:gosec // a port
			Since: timestamp(&a.Since), LastAt: timestamp(&a.Last), Listed: a.Listed,
		})
	}
	networks, err := scanning.MayAnswerFor(ctx, s.pool, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil {
		return err
	}
	for _, a := range networks {
		resp.MayAnswerFor = append(resp.MayAnswerFor, &apiv1.AnsweredForNetwork{
			Network: a.Network.String(), Transport: a.Transport, Port: uint32(a.Port), Protocol: a.Protocol, Addresses: uint32(a.Addresses), //nolint:gosec // both are small
			Since: timestamp(&a.Since), LastAt: timestamp(&a.Last),
		})
	}
	busy, err := scanning.BusyPorts(ctx, s.pool, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil {
		return err
	}
	for _, b := range busy {
		resp.BusyPorts = append(resp.BusyPorts, &apiv1.BusyPort{
			AddressSpace: &apiv1.Named{Id: b.SpaceID, Name: b.SpaceName}, Ip: b.IP.String(), Port: uint32(b.Port), Since: timestamp(&b.Since), LastAt: timestamp(&b.Last), //nolint:gosec // a port
		})
	}
	if resp.OwnPorts, err = s.ownPorts(ctx, s.pool, orgID, device); err != nil {
		return err
	}
	if resp.Vnc, err = s.vnc(ctx, s.pool, orgID, device); err != nil {
		return err
	}
	resp.Cameras, err = s.cameras(ctx, s.pool, orgID, device)
	return err
}

func (s scanService) ownPorts(ctx context.Context, q db.Querier, orgID, device string) ([]*apiv1.OwnPort, error) {
	list, err := scanning.OwnPorts(ctx, q, identity.OrgID(orgID), identity.DeviceID(device))
	if err != nil || len(list) == 0 {
		return nil, err
	}
	var ids []string
	for _, p := range list {
		ids = append(ids, p.By)
	}
	names, err := usernames(ctx, q, orgID, ids)
	if err != nil {
		return nil, err
	}
	var out []*apiv1.OwnPort
	for _, p := range list {
		out = append(out, &apiv1.OwnPort{Transport: p.Transport, Port: uint32(p.Port), By: &apiv1.Named{Id: p.By, Name: names[p.By]}, At: timestamp(&p.At)}) //nolint:gosec // a port
	}
	return out, nil
}

// usernames returns the names of some users, by ID. Those that don't exist any more aren't among them.
func usernames(ctx context.Context, q db.Querier, orgID string, ids []string) (map[string]string, error) {
	names := map[string]string{}
	rows, _ := q.Query(ctx, `SELECT user_id, username FROM users WHERE org_id = $1 AND user_id = ANY($2)`, orgID, ids)
	var id, name string
	_, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil })
	return names, err
}

// SetOwnPort implements the service.
func (s scanService) SetOwnPort(ctx context.Context, req *connect.Request[apiv1.SetOwnPortRequest]) (*connect.Response[apiv1.SetOwnPortResponse], error) {
	who, r, resp := caller(ctx), req.Msg, &apiv1.SetOwnPortResponse{}
	if t := r.GetTransport(); t != "tcp" && t != "udp" || r.GetPort() == 0 || r.GetPort() > 65535 {
		return nil, refuse(connect.CodeInvalidArgument, "that isn't a port")
	}
	var id string
	err := s.write(ctx, func(tx pgx.Tx) (err error) {
		if id, err = resolve(ctx, tx, who.orgID, r.GetDeviceId()); err != nil {
			return err
		}
		changed, err := scanning.SetOwnPort(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), r.GetTransport(), uint16(r.GetPort()), r.GetOwn(), who.id, s.now()) //nolint:gosec // checked above
		if errors.Is(err, scanning.ErrTooManyPorts) {
			return refuse(connect.CodeFailedPrecondition, "%s", err)
		}
		if err != nil {
			return err
		}
		if resp.OwnPorts, err = s.ownPorts(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !changed {
			leaveOut(ctx)
			return nil
		}
		// A visitor that somebody has said something about isn't one any more.
		if err := reindex(ctx, tx, who.orgID, `d.device_id = $2`, id); err != nil {
			return err
		}
		action := "device.port_not_own"
		if r.GetOwn() {
			action = "device.port_own"
		}
		return s.record(ctx, tx, logged{action, id, name, map[string]any{"port": fmt.Sprintf("%s/%d", r.GetTransport(), r.GetPort())}})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "said whose a port is", "device", id, "port", r.GetPort(), "transport", r.GetTransport(), "own", r.GetOwn(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// whyNot returns what keeps a device from being scanned anywhere, or nil if nothing does.
func whyNot(scans []*apiv1.DeviceScan) error {
	var unstaffed []string
	excluded, unsettled, strange, off, others := false, false, false, false, false
	site := ""
	for _, d := range scans {
		switch d.GetState() {
		case apiv1.ScanState_SCAN_STATE_OFF:
			return refuse(connect.CodeFailedPrecondition, "scanning is turned off for this device")
		case apiv1.ScanState_SCAN_STATE_PLANNED, apiv1.ScanState_SCAN_STATE_UNDERWAY:
			return nil
		case apiv1.ScanState_SCAN_STATE_NO_WORKER:
			unstaffed = append(unstaffed, d.GetAddressSpace().GetName())
		case apiv1.ScanState_SCAN_STATE_NO_WORKER_AT_SITE:
			others = true
			site = cmp.Or(site, d.GetNobodyAt().GetName())
		case apiv1.ScanState_SCAN_STATE_EXCLUDED:
			excluded = true
		case apiv1.ScanState_SCAN_STATE_UNSETTLED:
			unsettled = true
		case apiv1.ScanState_SCAN_STATE_NOT_OURS:
			strange = true
		case apiv1.ScanState_SCAN_STATE_RANGE_OFF:
			off = true
		}
	}
	switch {
	case unsettled:
		return refuse(connect.CodeFailedPrecondition,
			"this device's address keeps changing hands between hosts, so nobody could tell whose services a scan would find; it's scanned by itself once that has settled, which can take a day")
	case len(unstaffed) > 0:
		return refuse(connect.CodeFailedPrecondition, "there's no worker for %s, so there's nobody who could scan it", strings.Join(unstaffed, " or "))
	case site != "":
		return refuse(connect.CodeFailedPrecondition, "no worker is for the site %s, where this device is; every one is only for others", site)
	case others:
		return refuse(connect.CodeFailedPrecondition, "every worker is only for some sites, and it isn't known at which this device is; a worker without sites could scan it")
	case excluded:
		return refuse(connect.CodeFailedPrecondition, "this device's addresses are excluded")
	case off:
		return refuse(connect.CodeFailedPrecondition, "scanning is turned off for the range that this device is in")
	case strange:
		return refuse(connect.CodeFailedPrecondition,
			"this device only has addresses on the internet that aren't in any range or owned network, so it could be somebody else's; if it's yours, add its network to the owned networks first")
	}
	return errNothingToScan
}

var errNothingToScan = refuse(connect.CodeFailedPrecondition, "this device has no address right now that's its own")

// ScanNow implements the service.
func (s scanService) ScanNow(ctx context.Context, req *connect.Request[apiv1.ScanNowRequest]) (*connect.Response[apiv1.ScanNowResponse], error) {
	who, resp := caller(ctx), &apiv1.ScanNowResponse{}
	var id string
	err := s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		if id, err = resolve(ctx, tx, who.orgID, req.Msg.GetDeviceId()); err != nil {
			return err
		}
		before, err := s.scans(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := whyNot(before); err != nil {
			return err
		}
		err = scanning.Request(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), s.now())
		if errors.Is(err, scanning.ErrNotNow) {
			return errNothingToScan
		}
		if err != nil {
			return err
		}
		if resp.Scans, err = s.scans(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.scan_requested", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "asked for a scan", "device", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// ScanAllPorts implements the service.
func (s scanService) ScanAllPorts(ctx context.Context, req *connect.Request[apiv1.ScanAllPortsRequest]) (*connect.Response[apiv1.ScanAllPortsResponse], error) {
	who, resp := caller(ctx), &apiv1.ScanAllPortsResponse{}
	var id string
	err := s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		if id, err = resolve(ctx, tx, who.orgID, req.Msg.GetDeviceId()); err != nil {
			return err
		}
		before, err := s.scans(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := whyNot(before); err != nil {
			return err
		}
		err = scanning.RequestAllPorts(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), s.now())
		if errors.Is(err, scanning.ErrNotNow) {
			return errNothingToScan
		}
		if errors.Is(err, scanning.ErrBlocksOff) {
			return refuse(connect.CodeFailedPrecondition, "trying every port is turned off for this installation")
		}
		var notElig *scanning.ErrBlocksNotEligible
		if errors.As(err, &notElig) {
			return refuse(connect.CodeFailedPrecondition, "%s", whyNotEveryPort(notElig))
		}
		if err != nil {
			return err
		}
		if resp.Scans, err = s.scans(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.scan_all_ports_requested", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "asked for an all-ports scan", "device", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// AllowAllPorts implements the service.
func (s scanService) AllowAllPorts(ctx context.Context, req *connect.Request[apiv1.AllowAllPortsRequest]) (*connect.Response[apiv1.AllowAllPortsResponse], error) {
	who := caller(ctx)
	var id string
	err := s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		if id, err = resolve(ctx, tx, who.orgID, req.Msg.GetDeviceId()); err != nil {
			return err
		}
		err = scanning.AllowAllPorts(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id))
		if not := (*scanning.ErrBlocksNotEligible)(nil); errors.As(err, &not) {
			return refuse(connect.CodeFailedPrecondition, "%s", whyNotEveryPort(not))
		}
		if errors.Is(err, scanning.ErrNothingToAllow) {
			return refuse(connect.CodeFailedPrecondition, "%s", err)
		}
		if err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.all_ports_allowed", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "allowed that every port of a device is tried again", "device", id, "by", who.id)
	return connect.NewResponse(&apiv1.AllowAllPortsResponse{}), nil
}

// CancelScan implements the service.
func (s scanService) CancelScan(ctx context.Context, req *connect.Request[apiv1.CancelScanRequest]) (*connect.Response[apiv1.CancelScanResponse], error) {
	who, resp := caller(ctx), &apiv1.CancelScanResponse{}
	var id string
	err := s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		if id, err = resolve(ctx, tx, who.orgID, req.Msg.GetDeviceId()); err != nil {
			return err
		}
		any, err := scanning.Cancel(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), s.now())
		if err != nil {
			return err
		}
		if !any {
			return refuse(connect.CodeFailedPrecondition, "this device isn't being scanned, and nobody has asked for it")
		}
		if resp.Scans, err = s.scans(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"device.scan_cancelled", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "cancelled a scan", "device", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UpdateScanSettings implements the service.
func (s scanService) UpdateScanSettings(ctx context.Context, req *connect.Request[apiv1.UpdateScanSettingsRequest]) (*connect.Response[apiv1.UpdateScanSettingsResponse], error) {
	who, r, resp := caller(ctx), req.Msg.GetSettings(), &apiv1.UpdateScanSettingsResponse{}
	if limit := uint32(scanning.MaxEvery / time.Hour); r.GetEveryHours() > limit {
		return nil, refuse(connect.CodeInvalidArgument, "a device is scanned at least every %d days, unless it's turned off", limit/24)
	}
	settings := scanning.Settings{Off: r.GetOff(), Every: time.Duration(r.GetEveryHours()) * time.Hour, Full: r.GetAllPorts()}
	var id string
	err := s.writeAgain(ctx, func(tx pgx.Tx) (err error) {
		// Somebody can be merging it just now. Then this is about what it's a part of.
		list, _, err := lockMany(ctx, tx, who.orgID, []string{req.Msg.GetDeviceId()})
		if err != nil {
			return err
		}
		if len(list) != 1 {
			return noDevice(req.Msg.GetDeviceId())
		}
		id = list[0].id
		before, err := s.settings(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), revisionOf(before)); err != nil {
			return err
		}
		if err := scanning.Configure(ctx, tx, identity.OrgID(who.orgID), identity.DeviceID(id), settings, s.now()); err != nil {
			return err
		}
		if resp.Settings, err = s.settings(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		resp.SettingsRevision = revisionOf(resp.GetSettings())
		if resp.Scans, err = s.scans(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if !proto.Equal(before, resp.GetSettings()) { // a visitor that's scanned differently isn't one any more
			if err := reindex(ctx, tx, who.orgID, `d.device_id = $2`, id); err != nil {
				return err
			}
		}
		name, err := deviceNamed(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "device.scans_changed", id, name, scanFacts(before), scanFacts(resp.GetSettings()))
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed how a device is scanned", "device", id, "off", settings.Off, "every", settings.Every, "all_ports", settings.Full, "by", who.id)
	return connect.NewResponse(resp), nil
}
