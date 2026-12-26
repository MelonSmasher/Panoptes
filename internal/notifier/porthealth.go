package notifier

import (
	"fmt"
	"strconv"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutPortErrors describes ports of a switch that have gone bad.
func (n *Notifier) aboutPortErrors(ev *eventsv1.SwitchPortErrors, at time.Time, what *alert.Event) {
	name := alert.From(ev.GetName())
	what.Title = alert.Say("Many errors on ", counted(int(ev.GetTotal()), "port", "ports"), " of ", name)
	if len(ev.GetPorts()) == 1 && ev.GetTotal() == 1 {
		what.Title = alert.Say("Many errors on port ", alert.From(ev.GetPorts()[0].GetPort()), " of ", name)
	}
	ports := []map[string]any{}
	damaged := false
	for _, p := range ev.GetPorts() {
		since := p.GetSince().AsTime().UTC()
		value := alert.Say(alert.From(p.GetPort()), ": ", thousands(p.GetErrors()), " in ", hours(at.Sub(since)))
		if p.GetDamaged() > 0 {
			damaged = damaged || p.GetDamaged()*2 >= p.GetErrors()
			value = join(value, ", ", thousands(p.GetDamaged()), " of them damaged frames")
		}
		what.Facts = append(what.Facts, alert.Fact{Label: "Port", Value: value})
		ports = append(ports, map[string]any{"port": p.GetPort(), "errors": p.GetErrors(), "damaged": p.GetDamaged(), "since": since})
	}
	andMore(int(ev.GetTotal())-len(ports), what)
	if damaged {
		what.Facts = append(what.Facts, alert.Fact{Label: "What to do", Value: alert.Say("try another cable")})
	}
	n.aboutSwitch("port_errors", ev.GetInfrastructureDeviceId(), ev.GetName(), what)
	what.Details["ports"], what.Details["total"] = ports, ev.GetTotal()
}

// aboutPowerShort describes a switch that gives nearly all the power that it has.
func (n *Notifier) aboutPowerShort(ev *eventsv1.SwitchPowerShort, what *alert.Event) {
	what.Title = alert.Say("Nearly all the power for devices is used: ", alert.From(ev.GetName()))
	units := []map[string]any{}
	for _, u := range ev.GetUnits() {
		label := "Power"
		if len(ev.GetUnits()) > 1 || u.GetUnit() > 1 {
			label = "Power of unit " + strconv.FormatUint(uint64(u.GetUnit()), 10)
		}
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(fmt.Sprintf("%d of %d W", u.GetUsedWatts(), u.GetCapacityWatts()))})
		units = append(units, map[string]any{"unit": u.GetUnit(), "used_watts": u.GetUsedWatts(), "capacity_watts": u.GetCapacityWatts()})
	}
	n.aboutSwitch("power_short", ev.GetInfrastructureDeviceId(), ev.GetName(), what)
	what.Details["units"] = units
}

// aboutPowerRefused describes ports that what's connected to doesn't get power from.
func (n *Notifier) aboutPowerRefused(ev *eventsv1.SwitchPowerRefused, what *alert.Event) {
	what.Title = alert.Say("A switch refuses power to ", counted(int(ev.GetTotal()), "device", "devices"), ": ", alert.From(ev.GetName()))
	for _, p := range ev.GetPorts() {
		what.Facts = append(what.Facts, alert.Fact{Label: "Port", Value: alert.Say(alert.From(p))})
	}
	andMore(int(ev.GetTotal())-len(ev.GetPorts()), what)
	n.aboutSwitch("power_refused", ev.GetInfrastructureDeviceId(), ev.GetName(), what)
	what.Details["ports"], what.Details["total"] = ev.GetPorts(), ev.GetTotal()
}

func andMore(more int, what *alert.Event) {
	if more > 0 {
		what.Facts = append(what.Facts, alert.Fact{Label: "And", Value: alert.Say(fmt.Sprintf("%d more", more))})
	}
}

// hours says how long something took, to the hour.
func hours(d time.Duration) string {
	return counted(max(int(d.Round(time.Hour)/time.Hour), 1), "hour", "hours")
}

// thousands writes a number the way people do: 12,345.
func thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
