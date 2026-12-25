package notifier

import (
	"context"
	"fmt"
	"net"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutOverrun describes an eye from which there's too much of something. What to do depends on what
// that is: only for what an eye sends by itself can it be the eye.
func (n *Notifier) aboutOverrun(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeOverrun, what *alert.Event) error {
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, ev.GetSiteId())
	if err != nil {
		return err
	}
	what.Site = &site
	switch ev.GetKind() {
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD:
		overheard(ev, what)
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT:
		sent(ev, what)
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES:
		if err := newAddresses(ctx, q, orgID, ev, what); err != nil {
			return err
		}
	case eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES:
		tooManyChanges(ev, what)
	default:
		if err := newDevices(ctx, q, orgID, ev, what); err != nil {
			return err
		}
	}
	what.Details["eyes"] = []map[string]any{{"id": ev.GetEyeId(), "name": ev.GetEyeName()}}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/settings/eyes/" + ev.GetEyeId()
	}
	return nil
}

// whereOverrun returns what to call the place that it's about, and what kind of place that is.
func whereOverrun(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeOverrun, what *alert.Event) (place, label string, err error) {
	id := ev.GetInfrastructureDeviceId()
	if id == "" {
		what.Details["interface"] = ev.GetInterface()
		return ev.GetInterface(), "Interface", nil
	}
	device, err := named(ctx, q, `SELECT name FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = $2`, orgID, id)
	what.Details["infrastructure_device_id"] = id
	return device.Name, "Switch", err
}

// newDevices describes a place with more new devices than there's room for. Something there makes
// them up, or the network is larger than the settings expect.
func newDevices(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeOverrun, what *alert.Event) error {
	place, label, err := whereOverrun(ctx, q, orgID, ev, what)
	if err != nil {
		return err
	}
	where := alert.Fact{Label: label, Value: alert.Say(alert.From(place), ", as seen by the eye ", alert.From(ev.GetEyeName()))}
	if ev.GetEarly() {
		on := alert.Say(alert.From(place))
		if place == "" {
			on, where = alert.Say("a network of the eye ", alert.From(ev.GetEyeName())), alert.Fact{Label: "Eye", Value: alert.Say(alert.From(ev.GetEyeName()))}
		}
		what.Title = join("New devices keep coming on ", on)
		what.Facts = append(what.Facts, where,
			alert.Fact{Label: "What happened", Value: alert.Say("more new devices have turned up there than usual, in a short time or over some hours. All of them are in the inventory, and nothing is left out. But the next ones wait for their first scan like any other device that's due, so that they don't hold up the rest")},
			alert.Fact{Label: "What to do", Value: alert.Say("look at the new devices there. If many people have just come, or all phones have made up new addresses, it's fine. If not, something is making them up")},
		)
		what.Details["state"], what.Details["early"] = "overrun", true
		return nil
	}
	what.Title = alert.Say("Far too many new devices on ", alert.From(place))
	what.Facts = append(what.Facts, where,
		alert.Fact{Label: "What happened", Value: alert.Say(fmt.Sprintf("there was no room for %d of them so far, and those aren't in the inventory. Known devices go on as before", ev.GetRefused()))},
		alert.Fact{Label: "What to do", Value: alert.Say("find out what makes them up there. If they're real, raise PANOPTES_INGEST_NEW_DEVICES and PANOPTES_INGEST_NEW_DEVICES_PER_HOUR")},
	)
	what.Details["state"], what.Details["refused"] = "overrun", ev.GetRefused()
	return nil
}

// stateNewAddresses is what a webhook gets to see for that.
const stateNewAddresses = "new_addresses"

// newAddresses describes a place where known devices have more new addresses than there's room for. That's
// mostly phones, unless one device has most of them.
func newAddresses(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeOverrun, what *alert.Event) error {
	place, label, err := whereOverrun(ctx, q, orgID, ev, what)
	if err != nil {
		return err
	}
	what.Title = alert.Say("Too many new addresses on ", alert.From(place))
	what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(alert.From(place), ", as seen by the eye ", alert.From(ev.GetEyeName()))})
	todo := "mostly, that's many phones that make up new addresses each time they connect. If it's so here, raise PANOPTES_INGEST_NEW_DEVICES_PER_HOUR"
	if mac := ev.GetLoudestMac(); len(mac) == 6 {
		who := net.HardwareAddr(mac).String()
		what.Details["mac"], what.Details["percent"] = who, ev.GetLoudestPercent()
		if ev.GetLoudestPercent() > 50 {
			what.Facts = append(what.Facts, alert.Fact{Label: "Most of them from", Value: join(value(who), fmt.Sprintf(", which has about %d%%", ev.GetLoudestPercent()))})
			todo = "look at that device: hardly any needs so many addresses"
		}
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(fmt.Sprintf("there was no room for %d new addresses of known devices so far. The devices go on as before, and each address turns up when it's seen again and there's room", ev.GetRefused()))},
		alert.Fact{Label: "What to do", Value: alert.Say(todo)},
	)
	what.Details["state"], what.Details["refused"] = stateNewAddresses, ev.GetRefused()
	return nil
}

// tooManyChanges describes an eye that says that its hosts and addresses change all the time. What it says is
// believed as far as its allowance goes, so somebody has to look.
func tooManyChanges(ev *eventsv1.EyeOverrun, what *alert.Event) {
	what.Title = alert.Say("Eye reports far too many changes: ", alert.From(ev.GetEyeName()))
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(fmt.Sprintf("in 24 hours, addresses have changed hands %d times, and going by IPv4, there are about %d hosts. "+
			"Even a network of phones with a few power cuts only has 40 for each", ev.GetChanges(), ev.GetHosts()))},
		alert.Fact{Label: "What to do", Value: alert.Say("look at its networks, and at the eye's host. Many phones on a network with only IPv6 can look like this. If you can't explain it, somebody else may have its keys and make it up: revoke it, and enroll it anew")},
	)
	what.Details["state"], what.Details["changes"], what.Details["hosts"] = "too_many_changes", ev.GetChanges(), ev.GetHosts()
}

// overheard describes an interface where an eye hears more than it may send. The eye is fine: some
// device there is behind it, and it's named if it's known.
func overheard(ev *eventsv1.EyeOverrun, what *alert.Event) {
	where := alert.Say("a network of the eye ", alert.From(ev.GetEyeName()))
	if ev.GetInterface() != "" {
		where = alert.Say(alert.From(ev.GetInterface()), ", as heard by the eye ", alert.From(ev.GetEyeName()))
		what.Details["interface"] = ev.GetInterface()
	}
	what.Title = join("Far too much traffic to listen to on ", where)
	happened := "what the eye overhears there is ignored for a while. Its sweeps, its switches and its other networks go on as before"
	if ev.GetEarly() {
		what.Title = join("Unusually much traffic to listen to on ", where)
		happened = "for a day, more has been heard there than usual. Nothing is ignored so far"
	}
	todo := "find out which device there sends so many ARP, DHCP or mDNS messages, and stop it"
	if ev.GetAllInterfaces() {
		what.Title = alert.Say("Unusually much traffic to listen to on all networks of the eye ", alert.From(ev.GetEyeName()), " together")
		happened = "for a day, more has been heard on them than usual, and no single one has most of it. Nothing is ignored so far"
		todo = "find out what sends so many ARP, DHCP or mDNS messages on several networks at once. Somebody could be spreading a flood, so that no network stands out"
		what.Details["all_interfaces"] = true
	}
	if mac := ev.GetLoudestMac(); len(mac) == 6 {
		who := net.HardwareAddr(mac).String()
		what.Facts = append(what.Facts, alert.Fact{Label: "Loudest device", Value: join(value(who), fmt.Sprintf(", with about %d%% of it", ev.GetLoudestPercent()))})
		what.Details["mac"], what.Details["percent"] = who, ev.GetLoudestPercent()
		todo = "look at that device first: it's faulty, or somebody floods the network with it. If it has only a small part, the addresses are probably made up, and the switch can tell which port they come from"
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(happened)},
		alert.Fact{Label: "What to do", Value: alert.Say(todo)},
	)
	what.Details["state"], what.Details["early"] = "overheard", ev.GetEarly()
}

// sent describes an eye that sends more about its own runs than any eye should.
func sent(ev *eventsv1.EyeOverrun, what *alert.Event) {
	what.Title = alert.Say("Eye sends far too much: ", alert.From(ev.GetEyeName()))
	happened := "what it sends is ignored for a while, so its networks aren't watched"
	todo := "look at the eye's host. An eye that works never gets there, so if you can't explain it, somebody else may have its keys: revoke it, and enroll it anew"
	if ev.GetEarly() {
		what.Title = alert.Say("Eye sends unusually much: ", alert.From(ev.GetEyeName()))
		happened = "for a day, it has used more than a quarter of what it may send. Nothing is ignored so far"
		todo = "see what it scans and how often. If that's how it should be, raise PANOPTES_INGEST_EYE_BYTES_PER_HOUR"
	}
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What happened", Value: alert.Say(happened)},
		alert.Fact{Label: "What to do", Value: alert.Say(todo)},
	)
	what.Details["state"], what.Details["early"] = "sends_too_much", ev.GetEarly()
}

// streamReaders says what depends on each stream of the message bus.
var streamReaders = map[string]string{
	"OBS": "what the eyes find", "RESULTS": "what the workers find", "ENRICH": "the jobs for the workers",
	"IDX": "changes for the search", "HB": "how the eyes are doing", "EVT": "events for these alerts",
}

func streamName(stream string) string {
	if s := streamReaders[stream]; s != "" {
		return fmt.Sprintf("%s (stream %s)", s, stream)
	}
	return "stream " + stream
}

// aboutFilling describes a stream that nobody reads fast enough.
func aboutFilling(ev *eventsv1.BusFilling, what *alert.Event) {
	percent := 0
	if most := ev.GetMaxBytes(); most > 0 {
		percent = int(100 * float64(ev.GetBytes()) / float64(most))
	}
	what.Title = alert.Say("The message bus is filling up")
	what.Facts = append(what.Facts,
		alert.Fact{Label: "What's waiting", Value: alert.Say(streamName(ev.GetStream()))},
		alert.Fact{Label: "How full", Value: alert.Say(fmt.Sprintf("%d%%", percent))},
		alert.Fact{Label: "What to do", Value: alert.Say("see in the log of panoptes why it isn't keeping up")},
	)
	what.Details["state"], what.Details["stream"], what.Details["percent"] = "bus_filling", ev.GetStream(), percent
}

// aboutSetAside describes a message that nobody works on any more: it kept bringing its reader down, or it
// failed every time.
func aboutSetAside(ev *eventsv1.BusSetAside, what *alert.Event) {
	what.Title = alert.Say("Panoptes couldn't deal with a message, and has put it aside")
	what.Facts = append(what.Facts,
		alert.Fact{Label: "Subject", Value: alert.Say(alert.From(ev.GetSubject()))},
		alert.Fact{Label: "It was about", Value: alert.Say(streamName(ev.GetStream()))},
		alert.Fact{Label: "What to do", Value: alert.Say("report this as a mistake in Panoptes. If the subject names an eye or a worker, make sure that nobody else has got hold of it")},
	)
	what.Details["state"], what.Details["stream"], what.Details["subject"] = "bus_set_aside", ev.GetStream(), ev.GetSubject()
	what.Details["attempts"] = ev.GetAttempts()
}
