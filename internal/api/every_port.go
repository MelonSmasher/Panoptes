package api

import (
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	scanning "github.com/melonsmasher/panoptes/internal/results"
)

// everyPort reports whether every TCP port of any device can be tried here, if somebody wants that. Until it does, nothing
// of it is to be seen: no page, no question, no alert and no type of event.
func (s *Server) everyPort() bool { return !s.cfg.noEveryPort && scanning.WholeBlocksAllowed() }

// roundTypes are the types of events that only come of that.
var roundTypes = map[string]bool{"worker.shut_out": true, "range.rounds_stopped": true, "device.rounds_off": true}

// eventTypes returns the types that people can filter the log by.
func (s *Server) eventTypes() (list []string) {
	for _, t := range eventTypes {
		if s.everyPort() || !roundTypes[t] {
			list = append(list, t)
		}
	}
	return list
}

// triggers returns what people can have alerts about.
func (s *Server) triggers() (list []alert.Trigger) {
	for _, t := range alert.Triggers() {
		if s.everyPort() || t != alert.EveryPort {
			list = append(list, t)
		}
	}
	return list
}

var errNoEveryPort = refuse(connect.CodeFailedPrecondition, "this version can't scan every port of all devices yet")

// errOtherEveryPort is what a yes gets while the role results goes by other devices than the API. Nobody could say for whom it would be.
var errOtherEveryPort = refuse(connect.CodeFailedPrecondition, "the service that sends the scans still goes by another setting of %s. Restart all of Panoptes, look at the devices here again, and then switch it on", scanning.EnvOnly)

// decidedOn is what the log of changes says about the decision. Before anybody has made one, it's empty.
func decidedOn(on, answered bool) string {
	if !answered {
		return ""
	}
	return yesOrNo(on)
}

// SetWholeBlocks implements the service.
func (s settingsService) SetWholeBlocks(ctx context.Context, req *connect.Request[apiv1.SetWholeBlocksRequest]) (*connect.Response[apiv1.SetWholeBlocksResponse], error) {
	who, on := caller(ctx), req.Msg.GetEnabled()
	org := identity.OrgID(who.orgID)
	if on && !s.everyPort() {
		return nil, errNoEveryPort
	}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		if on {
			if _, differs, err := scanning.AsResultsDo(ctx, tx, org); err != nil {
				return err
			} else if differs {
				return errOtherEveryPort
			}
		}
		before, err := scanning.WholeBlocksEnabled(ctx, tx, org)
		if err == nil && !on {
			// What's stored is what the workers go by, even if nobody may have it here any more. So a no is always written.
			before, err = scanning.WholeBlocksStored(ctx, tx, org)
		}
		if err != nil {
			return err
		}
		// This takes the place of the old choice for single devices, all ports at once. It mustn't come back by itself once this is off again.
		if before != on && !on {
			if err := scanning.ForgetFullScans(ctx, tx, org); err != nil {
				return err
			}
		}
		if before != on {
			err := scanning.SetWholeBlocks(ctx, tx, org, on, s.now())
			if errors.Is(err, scanning.ErrWholeBlocksNotReady) {
				return errNoEveryPort
			}
			if err != nil {
				return err
			}
		}
		if before != on && on {
			if err := scanning.ForgetFullScans(ctx, tx, org); err != nil {
				return err
			}
		}
		first, err := scanning.AnswerEveryPort(ctx, tx, org)
		if err != nil {
			return err
		}
		if before == on && !first {
			leaveOut(ctx)
			return nil
		}
		return s.recordChange(ctx, tx, "installation.whole_blocks_changed", who.orgID, "Every TCP port",
			facts{"enabled": decidedOn(before, !first)}, facts{"enabled": yesOrNo(on)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "decided whether every port is tried", "enabled", on, "by", who.id)
	return connect.NewResponse(&apiv1.SetWholeBlocksResponse{Enabled: on}), nil
}

// GetEveryPort implements the service.
func (s settingsService) GetEveryPort(ctx context.Context, req *connect.Request[apiv1.GetEveryPortRequest]) (*connect.Response[apiv1.GetEveryPortResponse], error) {
	resp := &apiv1.GetEveryPortResponse{}
	if s.cfg.noEveryPort {
		return connect.NewResponse(resp), nil
	}
	org := identity.OrgID(caller(ctx).orgID)
	// One moment for all of it, or the numbers wouldn't add up.
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		// What's shown is what the role results does, since it sends the scans. If nobody gets any there, it's about those that this one has been told of.
		as, differs, err := scanning.AsResultsDo(ctx, tx, org)
		if err != nil {
			return err
		}
		there := scanning.WholeBlocksAllowedIn(as)
		if !there && !s.everyPort() {
			return nil
		}
		resp.Available, resp.SettingDiffers = true, differs
		if resp.Enabled, err = scanning.WholeBlocksEnabled(as, tx, org); err != nil {
			return err
		}
		if there {
			ctx = as
		}
		if resp.Answered, err = scanning.EveryPortAnswered(ctx, tx, org); err != nil || req.Msg.GetBrief() {
			return err
		}
		now, err := scanning.EveryPortNow(ctx, tx, org, s.now())
		if err != nil {
			return err
		}
		describeEveryPort(resp, now)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

var everyPortLimits = map[scanning.Limit]apiv1.EveryPortEstimate_Limit{
	scanning.LimitedByWorkers: apiv1.EveryPortEstimate_LIMIT_WORKERS, scanning.LimitedByRouters: apiv1.EveryPortEstimate_LIMIT_ROUTERS,
}

func describeEveryPort(resp *apiv1.GetEveryPortResponse, now *scanning.EveryPort) {
	for _, e := range now.Estimates {
		d := &apiv1.EveryPortEstimate{
			AddressSpace: &apiv1.Named{Id: e.SpaceID, Name: e.SpaceName}, Devices: asCount(e.Devices), Days: asCount(e.Days), Limit: everyPortLimits[e.Limit],
			Workers: asCount(e.Workers), WorkersNeeded: asCount(e.WorkersNeeded), ConnectionsPerHour: asCount(e.PerHour), MostPerHour: asCount(e.MostPerHour), Measured: e.Measured, MayBeRouted: asCount(e.Routed), Silent: asCount(e.Silent),
		}
		switch {
		case e.Workers == 0:
			d.Problem = apiv1.EveryPortEstimate_PROBLEM_NO_WORKER
		case e.OldWorker:
			d.Problem = apiv1.EveryPortEstimate_PROBLEM_OLD_WORKER
		}
		resp.Estimates = append(resp.Estimates, d)
	}
	for _, r := range now.Ranges {
		resp.Ranges = append(resp.Ranges, describeRangeOfPorts(r))
	}
	if s := now.Standstill; s != nil {
		resp.Standstill = &apiv1.EveryPortStandstill{WhyNot: string(s.Why), LastPartAt: timestamp(&s.Last), NextAt: timestamp(&s.Next)}
		if s.Because.ID != "" {
			resp.Standstill.Because = &apiv1.Named{Id: s.Because.ID, Name: s.Because.Name}
		}
	}
	leftOut := func(l scanning.LeftOut) *apiv1.EveryPortLeftOut {
		out := &apiv1.EveryPortLeftOut{Total: asCount(l.Total)}
		for _, d := range l.First {
			out.Devices = append(out.Devices, &apiv1.Named{Id: d.ID, Name: d.Name})
		}
		return out
	}
	resp.Machines, resp.Printers, resp.Troubled, resp.Neighbors = leftOut(now.Machines), leftOut(now.Printers), leftOut(now.Troubled), asCount(now.Neighbors)
	resp.Unscanned = leftOut(now.Unscanned)
	if now.Trial != nil {
		resp.Trial, resp.TrialUnknown = leftOut(*now.Trial), asCount(now.TrialUnknown)
		for _, m := range now.TrialMissing {
			resp.TrialMissing = append(resp.TrialMissing, &apiv1.Named{Id: m.ID, Name: m.Name})
		}
	}
}

func describeRangeOfPorts(r scanning.RangeOfPorts) *apiv1.EveryPortRange {
	d := &apiv1.EveryPortRange{Range: &apiv1.Named{Id: r.ID, Name: r.Network.String()}, AddressSpace: &apiv1.Named{Id: r.SpaceID, Name: r.SpaceName}, Off: r.Off}
	if r.Because.ID != "" {
		d.Because = &apiv1.Named{Id: r.Because.ID, Name: r.Because.Name}
	}
	return d
}

// SetRangeEveryPort implements the service.
func (s settingsService) SetRangeEveryPort(ctx context.Context, req *connect.Request[apiv1.SetRangeEveryPortRequest]) (*connect.Response[apiv1.SetRangeEveryPortResponse], error) {
	if !s.everyPort() {
		return nil, errNoEveryPort
	}
	who, id, off := caller(ctx), req.Msg.GetRangeId(), req.Msg.GetOff()
	org, resp := identity.OrgID(who.orgID), &apiv1.SetRangeEveryPortResponse{}
	err := s.change(ctx, who.orgID, func(tx pgx.Tx) error {
		changed, err := scanning.LeaveRangeOut(ctx, tx, org, id, off)
		if errors.Is(err, scanning.ErrNoRange) {
			return refuse(connect.CodeNotFound, "%s", err)
		}
		if err != nil {
			return err
		}
		r, err := scanning.RangeForPorts(ctx, tx, org, id)
		if err != nil {
			return err
		}
		resp.Range = describeRangeOfPorts(r)
		if !changed {
			leaveOut(ctx)
			return nil
		}
		action := "range.every_port_on"
		if off {
			action = "range.every_port_off"
		}
		return s.record(ctx, tx, logged{action, id, r.Network.String(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "decided whether every port is tried in a range", "range", id, "off", off, "by", who.id)
	return connect.NewResponse(resp), nil
}

// whyNotEveryPort says why every port of a device can't be tried now, for whoever has asked for it.
func whyNotEveryPort(e *scanning.ErrBlocksNotEligible) string {
	switch e.Why {
	case scanning.BlockWhyMachine:
		return "this may be a machine or a medical device, and those never get more than the usual ports"
	case scanning.BlockWhyPrinter:
		return "printers never get more than the usual ports"
	case scanning.BlockWhyRangeController:
		if e.BlockerName != "" {
			return fmt.Sprintf("%s in the same range may be a machine or a medical device, so only the usual ports are scanned there", e.BlockerName)
		}
		return "another device in the same range may be a machine or a medical device, so only the usual ports are scanned there"
	case scanning.BlockWhyOldWorker:
		return "an older worker here can't scan every port yet; update it first"
	case scanning.BlockWhyStoppedAnswering, scanning.BlockWhyHarmSuspected:
		return "this device stopped answering, so somebody has to allow scanning every port again first"
	case scanning.BlockWhyPaused:
		return "this device stopped answering lately, so its other ports are left alone for a while"
	case scanning.BlockWhyRefusing:
		return "this device refuses connections on every port that was open, so its other ports are left alone until one is open again"
	case scanning.BlockWhyShutOut:
		return "several devices refuse everything from the worker, so something may be shutting it out; their other ports are left alone until they answer again"
	case scanning.BlockWhyTakesEverything:
		return "something took connections on nearly every port of this device, so somebody has to allow scanning every port again first"
	case scanning.BlockWhyRangeStopped:
		return "several devices in this range stopped answering, or somebody left it out, so only the usual ports are scanned there"
	}
	switch e.Why {
	case scanning.BlockWhyNotInTrial:
		return "scanning every port is on trial with a few devices for now, and this isn't one of them"
	case "range_not_scanned": // it's on its way
		return "each device in this range needs a usual scan first, or a day, because one of them may be a machine or a medical device"
	}
	return "not every port of this device can be scanned right now"
}
