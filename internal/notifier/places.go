package notifier

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// place is a port of a switch, in a VLAN. What the switch reports about itself, and what people
// have called it there, is as foreign as any name from the network.
type place struct {
	Switch alert.Ref `json:"switch"`
	Port   string    `json:"port"`
	// PortLabel is what the switch's administrator has typed in for the port.
	PortLabel string `json:"port_label,omitempty"`
	// VLAN is 0 if it's not known.
	VLAN     uint32 `json:"vlan,omitempty"`
	VLANName string `json:"vlan_name,omitempty"`
	// SomewhereBehind says that the device isn't plugged in there: it's behind a switch at the other end that nobody reads.
	SomewhereBehind bool `json:"somewhere_behind,omitempty"`
}

// placeOf looks up what a location's switch, port and VLAN are called. It returns nil for none.
func placeOf(ctx context.Context, q db.Querier, orgID string, at *eventsv1.Location) (*place, error) {
	if at == nil {
		return nil, nil //nolint:nilnil // see above
	}
	p := &place{Switch: alert.Ref{ID: at.GetSwitchDeviceId(), Name: at.GetSwitchDeviceId()}, Port: at.GetPort(), VLAN: at.GetVlan(), SomewhereBehind: at.GetSomewhereBehind()}
	rows, err := q.Query(ctx, `
		SELECT i.device_id, i.name, coalesce(f.alias, ''), coalesce(v.name, '')
		FROM infrastructure_devices i
		LEFT JOIN infrastructure_interfaces f ON f.org_id = i.org_id AND f.infrastructure_device_id = i.infrastructure_device_id AND f.name = $3
		LEFT JOIN infrastructure_vlans v ON v.org_id = i.org_id AND v.infrastructure_device_id = i.infrastructure_device_id AND v.vlan = $4
		WHERE i.org_id = $1 AND i.device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2)`,
		orgID, p.Switch.ID, p.Port, int64(p.VLAN))
	if err == nil {
		_, err = pgx.ForEachRow(rows, []any{&p.Switch.ID, &p.Switch.Name, &p.PortLabel, &p.VLANName}, func() error { return nil })
	}
	if err != nil {
		return nil, fmt.Errorf("notifier: looking up a switch port: %w", err)
	}
	return p, nil
}

// port says which one it is.
func (p *place) port() alert.Text {
	return alert.Say("port ", alert.From(p.Port), " of ", alert.From(p.Switch.Name))
}

// where says it for a device: on the port, or only somewhere behind it.
func (p *place) where() alert.Text {
	if p.SomewhereBehind {
		return join("somewhere behind ", p.port())
	}
	return join("on ", p.port())
}

// kinds are what people call the types of devices that are on desks, and in front of them.
var kinds = map[string]string{
	"general purpose": "a computer", "VoIP phone": "a desk phone", "VoIP adapter": "a phone adapter", "phone": "a mobile phone", "PDA": "a tablet", "printer": "a printer",
	"print server": "a print server", "terminal": "a thin client", "webcam": "a camera", "media device": "a TV or speaker", "game console": "a game console",
	"WAP": "an access point", "storage-misc": "a storage device", "router": "a router", "broadband router": "an internet router", "switch": "a switch",
}

// aboutSwitchOnPort describes that there's another switch on a port now. What it's called is what it announces, if it does.
func aboutSwitchOnPort(ctx context.Context, q db.Querier, orgID string, s *eventsv1.SwitchOnPort, what *alert.Event) error {
	at, err := placeOf(ctx, q, orgID, s.GetLocation())
	if err != nil {
		return err
	}
	if at == nil {
		at = &place{} // nobody sends this
	}
	what.Details["port"], what.Details["by_crowd"] = at, s.GetByCrowd()
	fact := func(label string, v alert.Text) { what.Facts = append(what.Facts, alert.Fact{Label: label, Value: v}) }
	was := ""
	if kind := kinds[s.GetWasType()]; kind != "" {
		was, what.Details["was_type"] = ", where "+kind+" was", s.GetWasType()
	}
	todo := "nothing, if somebody has put it there on purpose. If not, find out who, and what's connected to it: those devices are only somewhere behind this port"
	if s.GetLeadsToDeviceId() != "" {
		to, err := placeOf(ctx, q, orgID, &eventsv1.Location{SwitchDeviceId: s.GetLeadsToDeviceId()})
		if err != nil {
			return err
		}
		name := s.GetLeadsToDeviceId()
		if to != nil {
			name, what.Details["leads_to"] = to.Switch.Name, to.Switch
		}
		what.Title = join("The switch ", alert.Say(alert.From(name)), " seems to be on ", at.port(), " now", was)
		how := "it says so there, or its address was seen there. Anybody can say that, and the switch itself doesn't confirm it"
		if s.GetUnasked() {
			how, what.Details["unasked"] = "it says so there, or its address was seen there. Anybody can say that, and the switch itself couldn't be asked, because nobody could read it since", true
		}
		fact("How that's known", alert.Say(how))
		todo = "nothing, if somebody has put a cable there. If not, look at what's plugged in: somebody may be pretending to be that switch. As long as it looks like this, nobody hears of the devices on this port"
	} else if s.GetByCrowd() {
		what.Title = join("Something with many devices is on ", at.port(), " now", was)
		fact("What it is", alert.Say("it doesn't say. Most likely it's a switch that nobody reads"))
	} else {
		it := "A switch"
		if s.GetComputer() {
			it, what.Details["computer"] = "A computer that forwards for others", true
			fact("How that's known", alert.Say("it announces itself with the address of a computer that's known. Anybody can do that"))
		}
		what.Title = join(it, " is on ", at.port(), " now", was)
		var name string
		rows, err := q.Query(ctx, `SELECT coalesce(nullif(n.system_name, ''), n.mac::text, '') FROM infrastructure_neighbors n JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
			WHERE n.org_id = $1 AND 'bridge' = ANY (n.capabilities) AND NOT n.capabilities && '{telephone,wlan_access_point}'
				-- Two switches can share a LAG, and either can have heard it.
				AND EXISTS (SELECT 1 FROM infrastructure_interfaces o JOIN infrastructure_devices w USING (org_id, infrastructure_device_id)
					JOIN infrastructure_interfaces p ON p.org_id = $1 AND (p.infrastructure_device_id = o.infrastructure_device_id AND $3 IN (p.name, p.lag) OR p.infrastructure_device_id = o.twin_device AND o.twin_port IN (p.name, p.lag))
					WHERE o.org_id = $1 AND w.device_id = $2 AND o.name = $3 AND p.infrastructure_device_id = n.infrastructure_device_id AND p.name = n.port)
			ORDER BY n.current DESC, n.remote_device_id IS NOT NULL, n.last_seen DESC, n.neighbor LIMIT 1`, orgID, at.Switch.ID, at.Port)
		if err == nil {
			_, err = pgx.ForEachRow(rows, []any{&name}, func() error { return nil })
		}
		if err != nil {
			return fmt.Errorf("notifier: looking up what's on a port: %w", err)
		}
		if name != "" {
			fact("It calls itself", alert.Say(alert.From(name)))
			what.Details["name"] = name
		}
	}
	fact("Port", at.all())
	fact("What to do", alert.Say(todo))
	return nil
}

// vlan says which one it is.
func (p *place) vlan() alert.Text {
	switch {
	case p.VLAN == 0:
		return alert.Say("an unknown VLAN")
	case p.VLANName != "":
		return alert.Say("VLAN ", p.VLAN, ", ", alert.From(p.VLANName))
	}
	return alert.Say("VLAN ", p.VLAN)
}

// all says everything that's known.
func (p *place) all() alert.Text {
	t := p.port()
	if p.PortLabel != "" {
		t = join(t, ", labeled ", alert.From(p.PortLabel))
	}
	if p.VLAN != 0 {
		t = join(t, ", in ", p.vlan())
	}
	return t
}

// aboutPlace describes an event about where a device is plugged in. who is the device.
func aboutPlace(ctx context.Context, q db.Querier, ev *eventsv1.Event, who alert.Text, what *alert.Event) error {
	var was, is *eventsv1.Location
	switch d := ev.GetDetail().(type) {
	case *eventsv1.Event_DeviceMoved:
		was, is = d.DeviceMoved.GetFrom(), d.DeviceMoved.GetTo()
	case *eventsv1.Event_DeviceVlanChanged:
		was, is = d.DeviceVlanChanged.GetFrom(), d.DeviceVlanChanged.GetTo()
	case *eventsv1.Event_DeviceNewOnPort:
		is = d.DeviceNewOnPort.GetLocation()
	}
	from, err := placeOf(ctx, q, ev.GetOrgId(), was)
	if err != nil {
		return err
	}
	to, err := placeOf(ctx, q, ev.GetOrgId(), is)
	if err != nil {
		return err
	}
	if to == nil {
		to = &place{} // nobody sends this
	}
	if from != nil {
		what.Details["from"] = from
	}
	what.Details["to"] = to
	fact := func(label string, v alert.Text) { what.Facts = append(what.Facts, alert.Fact{Label: label, Value: v}) }

	switch what.Trigger {
	case alert.VLANChanged:
		what.Title = join("VLAN changed: ", who, " is now in ", to.vlan())
		if from != nil {
			fact("Old VLAN", from.vlan())
		}
		fact("New VLAN", to.vlan())
		if to.SomewhereBehind {
			fact("Somewhere behind", to.port())
		} else {
			fact("Plugged into", to.port())
		}
	case alert.NewOnPort:
		what.Title = join("New on a port: ", who, " is on ", to.port())
		fact("Plugged into", to.all())
	default:
		what.Title = join("Device moved: ", who, " is now on ", to.port())
		if from != nil {
			fact("Before", from.all())
		}
		fact("Now", to.all())
		roamed := ev.GetDeviceMoved().GetRoamed()
		if what.Details["roamed"] = roamed; roamed {
			fact("Wireless", alert.Say("probably, because there's an access point on both ports"))
		}
	}
	return nil
}
