package notifier

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutSuspended describes an eye or a worker that's shut out for a while, because it flooded the
// message bus more than once, or logged in there under another name. No honest one does, so somebody else
// may be using its keys.
func (n *Notifier) aboutSuspended(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.BusSuspended, what *alert.Event) error {
	kind, id, page := "Eye", ev.GetEyeId(), "/settings/eyes/"+ev.GetEyeId()
	if id == "" {
		kind, id, page = "Worker", ev.GetWorkerId(), "/settings/workers"
	}
	if ev.GetSiteId() != "" {
		site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
		if err != nil {
			return err
		}
		what.Site = &site
	}
	until := ev.GetUntil().AsTime().UTC()
	how := fmt.Sprintf("it sent %d messages a second, %d MB in all, was cut off, and did it again. An honest one never sends that much",
		ev.GetMessagesPerSecond(), ev.GetBytesPerSecond()/1e6)
	if ev.GetHeartbeats() {
		how = fmt.Sprintf("it sent %d heartbeats a second. An honest one sends one every 30 seconds, a few more when something changes, "+
			"and at most one a second if it keeps crashing", ev.GetMessagesPerSecond())
	}
	why, todo := "flooding the message bus", "look at its host now. If somebody else may be using it, revoke it: otherwise it's let in again after that time"
	if ev.GetOtherName() {
		why, how = "logging in under another name", "it logged in to the message bus under another name than its own. An honest one never does that, so somebody else may have its keys"
		todo = "revoke it, unless you know who did it, and set its host up from scratch. Otherwise it's let in again after that time"
	}
	what.Title = alert.Say(kind+" shut out for "+why+": ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: kind, Value: alert.Say(alert.From(ev.GetName()), ", until "+until.Format("2006-01-02 15:04 MST"))},
		alert.Fact{Label: "What happened", Value: alert.Say(how)},
		alert.Fact{Label: "What to do", Value: alert.Say(todo)},
	)
	what.Details["state"], what.Details["until"] = "suspended", until
	switch {
	case ev.GetOtherName():
		what.Details["other_name"] = true
	case ev.GetHeartbeats():
		what.Details["heartbeats_per_second"] = ev.GetMessagesPerSecond()
	default:
		what.Details["messages_per_second"], what.Details["bytes_per_second"] = ev.GetMessagesPerSecond(), ev.GetBytesPerSecond()
	}
	about := []map[string]any{{"id": id, "name": ev.GetName()}}
	if kind == "Eye" {
		what.Details["eyes"] = about
	} else {
		what.Details["workers"] = about
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + page
	}
	return nil
}

// aboutUnguarded describes a message bus that nobody protects from floods.
func aboutUnguarded(ev *eventsv1.BusUnguarded, what *alert.Event) {
	since := "nobody has looked since Panoptes was installed"
	what.Details["state"] = "bus_unguarded"
	if at := ev.GetLastLookedAt(); at != nil {
		since = "nobody has looked since " + at.AsTime().UTC().Format("2006-01-02 15:04 MST")
		what.Details["last_looked_at"] = at.AsTime().UTC()
	}
	what.Title = alert.Say("Nobody looks for floods on the message bus")
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What's at stake", Value: alert.Say("everything goes on, but one stolen eye or worker could stop all of Panoptes")},
		alert.Fact{Label: "Since when", Value: alert.Say(since)},
		alert.Fact{Label: "What to do", Value: alert.Say("see in the log of nats-auth why it isn't at work")},
	)
}

// aboutUnguardedWorker describes a worker whose host's firewall guard doesn't hold it back. The problem is in the
// worker's words.
func (n *Notifier) aboutUnguardedWorker(ev *eventsv1.WorkerUnguarded, what *alert.Event) {
	since := ev.GetSince().AsTime().UTC()
	what.Title = alert.Say("The firewall guard on a worker's host isn't in place: ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Worker", Value: alert.Say(alert.From(ev.GetName()), ", since "+since.Format("2006-01-02 15:04 MST"))},
		alert.Fact{Label: "What's at stake", Value: alert.Say("it may reach every network that its host does. It goes on, and still leaves alone what you've excluded")},
		alert.Fact{Label: "What it says", Value: alert.Say(alert.From(ev.GetProblem()))},
		alert.Fact{Label: "What to do", Value: alert.Say("run panoptes-hostguard status on its host")},
	)
	n.aboutWorker("worker_unguarded", ev.GetWorkerId(), ev.GetName(), what)
	what.Details["problem"], what.Details["since"] = ev.GetProblem(), since
}

func (n *Notifier) aboutWorker(state, id, name string, what *alert.Event) {
	what.Details["state"], what.Details["workers"] = state, []map[string]any{{"id": id, "name": name}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/workers"
	}
}

// aboutUnread describes a switch that nobody reads, because its login isn't sent.
func (n *Notifier) aboutUnread(ev *eventsv1.SwitchUnread, what *alert.Event) {
	since := ev.GetSince().AsTime().UTC()
	what.Title = alert.Say("Nobody reads it at the moment: ", alert.From(ev.GetName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Switch", Value: alert.Say(alert.From(ev.GetName()), ", read by the eye ", alert.From(ev.GetEyeName()), " until "+since.Format("2006-01-02 15:04 MST"))},
		alert.Fact{Label: "Why", Value: alert.Say(ev.GetWhy() + ". So its login isn't sent")},
		alert.Fact{Label: "What's at stake", Value: alert.Say("Panoptes doesn't notice what's plugged in there, or taken away")},
		alert.Fact{Label: "What to do", Value: alert.Say(ev.GetHelp())},
	)
	n.aboutSwitch("switch_unread", ev.GetInfrastructureDeviceId(), ev.GetName(), what)
	what.Details["why"], what.Details["since"] = ev.GetWhy(), since
	what.Details["eyes"] = []map[string]any{{"id": ev.GetEyeId(), "name": ev.GetEyeName()}}
}

// gearTitles say what's the matter with gear in a management network, by the cause of the question.
var gearTitles = map[string]string{
	"waits":     "Network gear waits until somebody says that it may be read, in ",
	"refused":   "Network gear turns down the login, in ",
	"unclear":   "It isn't clear which device this is, in ",
	"address":   "Network gear answers at an address that it doesn't say is its own, in ",
	"merged":    "Two devices answer that somebody has made one, in ",
	"claimed":   "Something else says that it has the address of network gear, in ",
	"moved":     "Network gear is read at another address from now on, in ",
	"displaced": "Other hardware answers where network gear was, in ",
	"changed":   "New network gear isn't read any more until somebody presses again, in ",
	"paused":    "A login isn't tried on new network gear for now, in ",
}

// ours is an address or a network that Panoptes knows itself, such as the one where gear is read. It's written as it is. Anything else in its place is
// somebody else's text.
func ours(s string) alert.Part {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return value(a.Unmap().String())
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return value(p.String())
	}
	return alert.From(s)
}

// whyOf is why people are asked about gear. That can name a device. Only the reason why gear has moved never does: it's our own words, with the address
// where it was read.
func whyOf(cause, why string) alert.Text {
	if cause == "moved" {
		return alert.Say(why)
	}
	return alert.Say(alert.From(why))
}

// aboutGear describes a question about gear in a management network.
func (n *Notifier) aboutGear(ev *eventsv1.GearQuestion, what *alert.Event) {
	title := gearTitles[ev.GetCause()]
	if title == "" {
		title = gearTitles["waits"]
	}
	what.Title = alert.Say(title+"the network ", ours(ev.GetNetwork()))
	if ev.GetCause() == "returned" {
		devices := fmt.Sprintf("%d devices have", ev.GetTotal())
		if ev.GetTotal() == 1 {
			devices = "One device has"
		}
		what.Site = &alert.Ref{ID: ev.GetSiteId(), Name: ev.GetNetwork()}
		what.Title = alert.Say(devices, " come back into service at ", alert.From(ev.GetNetwork()))
	}
	if ev.GetCause() == "retired" {
		devices := fmt.Sprintf("%d devices", ev.GetTotal())
		if ev.GetTotal() == 1 {
			devices = "one device"
		}
		what.Site = &alert.Ref{ID: ev.GetSiteId(), Name: ev.GetNetwork()}
		what.Title = alert.Say("Panoptes took ", devices, " out of service ", alert.From(ev.GetWhy()), " at ", alert.From(ev.GetNetwork()))
	}
	gear := []map[string]any{}
	for _, g := range ev.GetGear() {
		device := alert.Say(ours(g.GetAddress()))
		if g.GetName() != "" {
			device = join(device, ", ", alert.From(g.GetName()))
		}
		if ev.GetWhy() == "" && g.GetWhy() != "" {
			device = join(device, ": ", whyOf(ev.GetCause(), g.GetWhy()))
		}
		what.Facts = append(what.Facts, alert.Fact{Label: "Device", Value: device})
		gear = append(gear, map[string]any{"address": g.GetAddress(), "name": g.GetName(), "why": g.GetWhy()})
	}
	if more := int(ev.GetTotal()) - len(ev.GetGear()); more > 0 && len(ev.GetGear()) > 0 {
		what.Facts = append(what.Facts, alert.Fact{Label: "And", Value: alert.Say(fmt.Sprintf("%d more", more))})
	}
	if ev.GetWhy() != "" && ev.GetCause() != "retired" {
		what.Facts = append(what.Facts, alert.Fact{Label: "Why", Value: whyOf(ev.GetCause(), ev.GetWhy())})
	}
	if ev.GetCause() != "retired" && ev.GetCause() != "returned" {
		what.Facts = append(what.Facts, alert.Fact{Label: "What to do", Value: alert.Say(ev.GetHelp())})
	}
	what.Details["state"], what.Details["network"], what.Details["cause"], what.Details["gear"], what.Details["total"] = "gear_question", ev.GetNetwork(), ev.GetCause(), gear, ev.GetTotal()
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/switches"
		if ev.GetCause() == "retired" {
			what.URL += "/out-of-service"
		} else if ev.GetManagementNetworkId() != "" {
			what.URL += "?gear=" + url.QueryEscape(ev.GetManagementNetworkId())
		}
	}
}

func (n *Notifier) aboutSwitch(state, id, name string, what *alert.Event) {
	what.Details["state"], what.Details["switches"] = state, []map[string]any{{"id": id, "name": name}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/switches"
	}
}

// siteOfSwitch fills in where the switch is that a notice of aboutSwitch is about. Without that, whoever only wants to hear
// of some sites would never hear of the switches there.
func siteOfSwitch(ctx context.Context, q db.Querier, orgID string, what *alert.Event) error {
	list, _ := what.Details["switches"].([]map[string]any)
	if what.Site != nil || len(list) != 1 {
		return nil
	}
	var site alert.Ref
	rows, err := q.Query(ctx, `SELECT s.site_id, s.name FROM infrastructure_devices i JOIN sites s USING (org_id, site_id) WHERE i.org_id = $1 AND i.infrastructure_device_id = $2`, orgID, list[0]["id"])
	if err == nil {
		_, err = pgx.ForEachRow(rows, []any{&site.ID, &site.Name}, func() error { what.Site = &site; return nil })
	}
	if err != nil {
		return fmt.Errorf("notifier: looking up where a switch is: %w", err)
	}
	return nil
}
