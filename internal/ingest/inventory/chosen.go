package inventory

import (
	"context"
	"slices"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/chosen"
)

// nobodysChoices takes back what devices without a MAC address only had for the time being, once it's known which ones they are. That's before what a
// merged device has goes to the other one.
func (t *Tx) nobodysChoices(ctx context.Context, ch *identity.Changes) (err error) {
	known := slices.Clone(t.newMACs)
	for _, a := range ch.Aliases {
		known = append(known, string(a.Old))
	}
	if len(known) > 0 {
		t.turnedOn, err = chosen.Known(ctx, t.Tx, string(t.org), known)
	}
	return err
}

// choicesThatWait gives devices that have just been found what people had decided about them before a restore. That's before anybody asks for a scan.
func (t *Tx) choicesThatWait(ctx context.Context, ch *identity.Changes) error {
	drop := func(id string, denied chosen.Choice) error {
		device := identity.DeviceID(id)
		for protocol, word := range map[string]*chosen.Word{"vnc": denied.VNC, "rtsp": denied.Camera} {
			if word != nil && !word.Allowed {
				if err := DropPictures(ctx, t, t.org, device, protocol); err != nil {
					return err
				}
			}
		}
		t.Touch(device)
		return nil
	}
	// A MAC can be heard before its first binding. Conversely a device
	// previously known by IP alone can come back with a MAC right away.
	ids := slices.Clone(t.newMACs)
	for _, b := range ch.Bindings {
		if b.ClosedAt.IsZero() {
			ids = append(ids, string(b.Device))
		}
	}
	if len(ids) > 0 {
		if err := chosen.Found(ctx, t.Tx, string(t.org), ids, t.turnedOn, drop); err != nil {
			return err
		}
	}
	for _, d := range ch.Devices {
		if d.Device.Kind == identity.KindProvisional {
			ids = append(ids, string(d.Device.ID))
		}
	}
	if len(ids) > 0 {
		return chosen.Seen(ctx, t.Tx, string(t.org), ids, drop)
	}
	return nil
}
