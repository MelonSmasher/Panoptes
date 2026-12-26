package notifier

import (
	"context"
	"fmt"
	"net"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutDisagreement describes two eyes that contradict each other. The likely reason comes first: two
// networks with the same addresses that were put into one address space. The other one is that an eye
// makes things up.
func (n *Notifier) aboutDisagreement(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.EyeDisagreement, devices map[string]*device, what *alert.Event) error {
	if len(ev.GetEyes()) != 2 {
		return fmt.Errorf("notifier: a disagreement between %d eyes", len(ev.GetEyes()))
	}
	a, b := ev.GetEyes()[0], ev.GetEyes()[1]
	eyes := join(alert.From(a.GetEyeName()), " and ", alert.From(b.GetEyeName()))
	ip := addr(ev.GetIp())
	if ev.GetAddresses() > 0 {
		what.Title = join(eyes, " report different devices at ", counted(int(ev.GetAddresses()), "address", "addresses"))
	} else {
		what.Title = join(eyes, " report different names for ", counted(int(ev.GetNames()), "device", "devices"))
	}
	site, err := named(ctx, q, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, a.GetSiteId())
	if err != nil {
		return err
	}
	if a.GetSiteId() == b.GetSiteId() {
		what.Site = &site
	}
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(v...)})
	}
	list := []map[string]any{}
	var seen []alert.Text
	for _, id := range ev.GetDeviceIds() {
		d := devices[id]
		if d == nil {
			continue
		}
		who := alert.Say("a device without a name")
		if d.Name != "" {
			who = alert.Say(alert.From(d.Name))
		} else if len(d.MACs) > 0 {
			who = alert.Say(value(d.MACs[0].MAC))
		}
		seen, list = append(seen, who), append(list, map[string]any{"id": d.ID, "name": d.Name})
	}
	switch {
	case ip != "" && len(seen) == 2:
		fact("For example", value(ip), ", which ", seen[0], " has. The other eye sees ", seen[1], " there")
	case ip != "" && len(seen) == 1:
		fact("For example", value(ip), ", which ", seen[0], " has. The other eye says that nobody is there")
	case ip != "":
		fact("For example", value(ip))
	case len(seen) > 0:
		fact("For example", seen[0])
	}
	if ev.GetAddresses() > 0 {
		fact("What to do", "if these are separate networks, put them into address spaces of their own. If not, one of the eyes may be wrong, or somebody may have taken it over")
		fact("Until then", "each address stays with the device that had it. The others are devices too, just without that address")
	} else {
		fact("What to do", "look at both eyes. One of them may be wrong, or somebody may have taken it over")
		fact("Until then", "each device keeps the name that it had")
	}
	what.Details["state"], what.Details["addresses"], what.Details["names"], what.Details["since"] = "disagreement", ev.GetAddresses(), ev.GetNames(), ev.GetSince().AsTime().UTC()
	what.Details["eyes"] = []map[string]any{{"id": a.GetEyeId(), "name": a.GetEyeName()}, {"id": b.GetEyeId(), "name": b.GetEyeName()}}
	what.Details["devices"] = list
	if ip != "" {
		what.Details["ip"] = ip
	}
	if n.cfg.PublicURL != "" {
		if what.URL = n.cfg.PublicURL + "/settings/eyes"; ev.GetAddresses() > 0 {
			what.URL = n.cfg.PublicURL + "/settings/sites" // where the address spaces are
		}
	}
	return nil
}

// aboutClaim describes a switch that lists the MAC address of another device as its own.
func aboutClaim(ctx context.Context, q db.Querier, orgID string, ev *eventsv1.SwitchClaimsHost, devices map[string]*device, what *alert.Event) error {
	mac := net.HardwareAddr(ev.GetMac()).String()
	what.Title = alert.Say("A switch says that another device's address is its own: ", alert.From(ev.GetName()))
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(v...)})
	}
	what.Details["state"], what.Details["mac"], what.Details["interface"] = "claims_host", mac, ev.GetInterface()
	if ev.GetInterface() != "" {
		fact("It says", "its interface ", alert.From(ev.GetInterface()), " has ", value(mac))
	} else {
		fact("It says", "one of its interfaces has ", value(mac))
	}
	who := alert.Say("another device")
	if d := devices[ev.GetClaimedDeviceId()]; d != nil {
		what.Details["claimed_device"] = map[string]any{"id": d.ID, "name": d.Name}
		if who = alert.Say("a device without a name"); d.Name != "" {
			who = alert.Say(alert.From(d.Name))
		}
	}
	at, err := placeOf(ctx, q, orgID, ev.GetPluggedIn())
	if err != nil {
		return err
	}
	if at != nil {
		what.Details["plugged_in"] = at
		how := "plugged into "
		if at.SomewhereBehind {
			how = "somewhere behind "
		}
		fact("But that's", who, ", which was last ", how, at.port())
	} else {
		fact("But that's", who)
	}
	fact("What happened", "the switch isn't believed, and the device stays as it is")
	fact("What to do", "if virtual machines run on it, this is normal. Otherwise somebody may have changed its settings, or taken it over")
	return nil
}

func counted(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
