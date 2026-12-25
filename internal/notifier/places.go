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
}

// placeOf looks up what a location's switch, port and VLAN are called. It returns nil for none.
func placeOf(ctx context.Context, q db.Querier, orgID string, at *eventsv1.Location) (*place, error) {
	if at == nil {
		return nil, nil //nolint:nilnil // see above
	}
	p := &place{Switch: alert.Ref{ID: at.GetSwitchDeviceId(), Name: at.GetSwitchDeviceId()}, Port: at.GetPort(), VLAN: at.GetVlan()}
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
		fact("Plugged into", to.port())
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
