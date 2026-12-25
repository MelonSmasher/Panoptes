package notifier

import (
	"context"
	"fmt"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// roundsEvery is how often to look at what came of trying every port.
const roundsEvery = time.Minute

// watchRounds has people told when trying every port of the devices has had to stop somewhere.
func (n *Notifier) watchRounds(ctx context.Context) {
	for ctx.Err() == nil {
		if err := n.rounds.Look(ctx, n.cfg.Now()); err != nil && ctx.Err() == nil {
			n.log.WarnContext(ctx, "couldn't look at what came of trying every port", "error", err)
		}
		pause(ctx, max(n.cfg.Tick, roundsEvery))
	}
}

// aboutShutOut describes a worker to which everything has been refused for a day.
func (n *Notifier) aboutShutOut(ev *eventsv1.WorkerShutOut, what *alert.Event) {
	since := ev.GetSince().AsTime().UTC()
	what.Title = alert.Say("Something seems to shut a worker out: ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Worker", Value: alert.Say(alert.From(ev.GetName()), ", since "+since.Format("2006-01-02 15:04 MST"))},
		alert.Fact{Label: "What happened", Value: alert.Say("every port that was open on " + counted(int(ev.GetDevices()), "device", "devices") + " has refused it for a day. A firewall or a security system often does that in the devices' names")},
		alert.Fact{Label: "What it means", Value: alert.Say("those ports go on counting as open until one of them answers again, so what Panoptes shows of them may be old. If some of them are left alone meanwhile, and not tried on every port any more, you don't hear of each")},
		alert.Fact{Label: "What to do", Value: alert.Say("look for the worker's address in your firewall or security system, and allow it there. Then scan one of the devices again")},
	)
	n.aboutWorker("worker_shut_out", ev.GetWorkerId(), ev.GetName(), what)
	what.Details["devices"], what.Details["since"] = ev.GetDevices(), since
}

// aboutStoppedRounds describes a network in which several devices had trouble.
func (n *Notifier) aboutStoppedRounds(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.RangeRoundsStopped, what *alert.Event) error {
	until := ev.GetUntil().AsTime().UTC()
	if ev.GetSiteId() != "" {
		site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
		if err != nil {
			return err
		}
		what.Site = &site
	}
	space, err := named(ctx, q, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, orgID, ev.GetAddressSpaceId())
	if err != nil {
		return err
	}
	where := alert.Say("several networks of ", alert.From(space.Name))
	if ev.GetCidr() != "" {
		where = alert.Say(value(ev.GetCidr()))
	}
	if ev.GetForGood() {
		n.aboutManyLeftAlone(ev, where, space, what)
		return nil
	}
	what.Title = join("Not scanning every port for a day in ", where)
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: join(counted(int(ev.GetDevices()), "device", "devices")+" stopped answering within a day while ", alert.From(ev.GetWorkerName()), " scanned all of their ports")},
		alert.Fact{Label: "What it means", Value: alert.Say("it may be too much for them, or for a router on the way. It goes on by itself after " + until.Format("2006-01-02 15:04 MST") + ", and the usual scans never stopped")},
		alert.Fact{Label: "What to do", Value: alert.Say("check that the devices there work, and restart those that don't. If it happens again, leave that network out in the settings, or lower PANOPTES_ENRICH_ROUTED_RATE if a small router is on the way")},
	)
	what.Details["state"], what.Details["until"], what.Details["devices"], what.Details["address_space"] = "rounds_stopped", until, ev.GetDevices(), space
	what.Details["workers"] = []map[string]any{{"id": ev.GetWorkerId(), "name": ev.GetWorkerName()}}
	if ev.GetCidr() != "" {
		what.Details["network"] = ev.GetCidr()
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/every-port"
	}
	return nil
}

// aboutManyLeftAlone describes a network in which so many devices are left alone that it's hardly each one's own trouble.
func (n *Notifier) aboutManyLeftAlone(ev *eventsv1.RangeRoundsStopped, where alert.Text, space alert.Ref, what *alert.Event) {
	worker := alert.Say("a worker")
	if ev.GetWorkerName() != "" {
		worker = alert.Say(alert.From(ev.GetWorkerName()))
		what.Details["workers"] = []map[string]any{{"id": ev.GetWorkerId(), "name": ev.GetWorkerName()}}
	}
	what.Title = join("Not scanning every port any more of "+counted(int(ev.GetDevices()), "device", "devices")+" in ", where)
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: join("they stopped answering while ", worker, " scanned all of their ports. With so many, it's mostly a firewall or a security system that shuts the worker out")},
		alert.Fact{Label: "What it means", Value: alert.Say("Panoptes leaves their other ports alone until an administrator allows it again. If more of them follow there, you don't hear of each. They still get their usual scan each day")},
		alert.Fact{Label: "What to do", Value: alert.Say("look for the worker's address in your firewall or security system, and allow it there. Then allow scanning every port again on the devices' pages. If it isn't that, leave this network out in the settings")},
	)
	what.Details["state"], what.Details["devices"], what.Details["address_space"], what.Details["network"] = "rounds_off", ev.GetDevices(), space, ev.GetCidr()
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/every-port"
	}
}

// roundsOff says why nobody tries every port of a device any more, for a while or until somebody allows it.
func roundsOff(ev *eventsv1.DeviceRoundsOff, what *alert.Event) {
	what.Details["state"], what.Details["reason"] = "rounds_off", "rounds"
	happened := "it stopped answering while all of its ports were being scanned"
	if n := ev.GetTimes(); n > 1 {
		happened = fmt.Sprintf("it has stopped answering %s now while all of its ports were being scanned", map[bool]string{true: "twice", false: fmt.Sprintf("%d times", n)}[n == 2])
	}
	means := "Panoptes leaves its other ports alone until an administrator allows it again. It still gets its usual scan each day"
	todo := "check that it works, and restart it if it doesn't. If it only sleeps a lot, allow scanning every port again on its page"
	switch until := ev.GetUntil(); {
	case ev.GetReason() == eventsv1.DeviceRoundsOff_REASON_SCANS:
		happened, what.Details["reason"] = "it stopped answering in three usual scans in a row", "usual_scans"
	case until != nil:
		at := until.AsTime().UTC()
		what.Details["until"] = at
		means = "Panoptes leaves its other ports alone until " + at.Format("2006-01-02 15:04 MST") + ", and then goes on at a quarter of the pace. It still gets its usual scan each day"
		todo = "check now that it works, and restart it if it doesn't. If it does something that matters, leave its range out in the settings, or switch it off for scans"
	case ev.GetTimes() < 3:
		happened += ", and it was still silent in the next usual scan"
	}
	if ev.GetReason() != eventsv1.DeviceRoundsOff_REASON_SCANS {
		what.Details["times"] = max(ev.GetTimes(), 1)
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(happened + ". It may be too much for it")},
		alert.Fact{Label: "What it means", Value: alert.Say(means)},
		alert.Fact{Label: "What to do", Value: alert.Say(todo)},
	)
}
