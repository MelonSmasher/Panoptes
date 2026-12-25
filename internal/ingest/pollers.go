package ingest

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	eyebus "github.com/melonsmasher/panoptes/internal/eye/bus"
)

// Right after a sweep, the switches have every host that answered in their forwarding tables, and
// the routers have the MAC addresses of a routed range. An eye that polls them knows of its own
// sweeps, but eyes never hear of each other's. So ingest tells them.
//
// None of this has to arrive. The devices are also read on their schedules.

const (
	// tipWithin is how old a sweep can be. Most switches forget a host after five minutes, and an
	// eye that was cut off sends the sweeps of hours.
	tipWithin = 3 * time.Minute
	// tipGap is how soon an eye can be told about the same range again. It doesn't read a device
	// again within five minutes because of a sweep. This is a little less, so that a sweep every
	// five minutes never comes too early.
	tipGap = 4 * time.Minute
)

// tip is what to tell an eye after another one's sweep.
type tip struct {
	about tipKey
	sweep *eyev1.AfterSweep
}

type tipKey struct{ org, eye, rng string }

// noteSweep works out who polls the devices that have learned something from a run, apart from
// the eye that made it. They're told once the transaction is through.
func (t *taking) noteSweep(ctx context.Context, r *run) error {
	if !r.header.GetComplete() || t.evidence.batch.Now.Sub(r.finished) > tipWithin {
		return nil
	}
	target := r.header.GetTarget().GetRange()
	sweep := &eyev1.AfterSweep{Prefix: target.GetPrefix()}
	var near []string
	switch r.header.GetMethod() {
	case envelopev1.Method_METHOD_ARP_SWEEP:
		sweep.VlanId = target.VlanId
		// The same VLAN number can mean another network at another site.
		for _, d := range t.net.devices {
			if d.Site == r.rng.Site && d.Eye != "" && d.Eye != r.eye {
				near = append(near, d.ID)
			}
		}
		if len(near) > 0 && target.VlanId != nil {
			var err error
			if near, err = carrying(ctx, t.Tx, r.org, near, target.GetVlanId()); err != nil {
				return err
			}
		}
	case envelopev1.Method_METHOD_IP_SWEEP:
		sweep.Routed = true
		for _, s := range t.net.served {
			if s.Range == r.rng.ID {
				near = append(near, s.Table.Router)
			}
		}
	default:
		return nil
	}
	byEye := map[string][]string{}
	for _, d := range t.net.devices {
		if d.Eye != "" && d.Eye != r.eye && slices.Contains(near, d.ID) {
			byEye[d.Eye] = append(byEye[d.Eye], d.ID)
		}
	}
	for _, eye := range slices.Sorted(maps.Keys(byEye)) {
		s := proto.CloneOf(sweep)
		s.InfrastructureDeviceIds = byEye[eye]
		t.tips = append(t.tips, tip{tipKey{r.org, eye, r.rng.ID}, s})
	}
	return nil
}

// carrying returns which of some devices have a VLAN.
func carrying(ctx context.Context, tx pgx.Tx, org string, devices []string, vlan uint32) ([]string, error) {
	rows, _ := tx.Query(ctx, `
		SELECT infrastructure_device_id FROM infrastructure_vlans WHERE org_id = $1 AND infrastructure_device_id = ANY($2) AND vlan = $3
		UNION SELECT infrastructure_device_id FROM infrastructure_interfaces
			WHERE org_id = $1 AND infrastructure_device_id = ANY($2) AND (pvid = $3 OR $3 = ANY(tagged_vlans) OR $3 = ANY(untagged_vlans))`,
		org, devices, int32(vlan)) //nolint:gosec // a number that no VLAN has finds nothing
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("ingest: looking for the switches of a VLAN: %w", err)
	}
	return list, nil
}

// passOn tells other eyes what they should know. It doesn't wait for the bus, because there may be more to
// work on.
func (i *Ingest) passOn(tips []tip) {
	if len(tips) == 0 {
		return
	}
	now := i.cfg.Now()
	i.tipping.Lock()
	maps.DeleteFunc(i.tipped, func(_ tipKey, at time.Time) bool { return now.Sub(at).Abs() >= tipGap })
	tips = slices.DeleteFunc(slices.Clone(tips), func(t tip) bool {
		if _, lately := i.tipped[t.about]; lately {
			return true
		}
		i.tipped[t.about] = now
		return false
	})
	i.tipping.Unlock()
	i.telling.Go(func() {
		for _, t := range tips {
			if err := i.tell(t.about.org, t.about.eye, &eyev1.Command{Command: &eyev1.Command_AfterSweep{AfterSweep: t.sweep}}); err != nil {
				i.log.Debug("couldn't tell an eye about another one's sweep", "eye", t.about.eye, "range", t.about.rng, "error", err)
			}
		}
	})
}

// tellOver returns a function that sends commands over a connection.
func tellOver(nc *nats.Conn) func(org, eye string, c *eyev1.Command) error {
	return func(org, eye string, c *eyev1.Command) error {
		if !nc.IsConnected() {
			return nats.ErrDisconnected
		}
		return eyebus.Tell(nc, org, eye, c)
	}
}
