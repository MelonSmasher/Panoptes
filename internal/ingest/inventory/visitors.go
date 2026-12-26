package inventory

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// quieten marks an event as one about a visitor, if it only says what that one does.
func quieten(ev *eventsv1.Event) {
	if outbox.AboutOneDevice(ev) {
		ev.Baseline, ev.Visitor = true, true
		ev.FirstScan, ev.NewData, ev.NewRules, ev.QuietBecause = false, false, false, 0 // there's one reason at most
	}
}

// quietVisitors marks the events about visitors, whoever they come from: what a visitor does, or what answers on it,
// is of no interest to anybody.
func (t *Tx) quietVisitors(ctx context.Context) error {
	var ids []string
	for _, ev := range t.events {
		if !ev.GetVisitor() && outbox.AboutOneDevice(ev) {
			ids = append(ids, ev.GetDeviceId())
		}
	}
	visitors, err := t.devicesWhere(ctx, ids, `d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id)`)
	if err != nil {
		return err
	}
	// What a device does before anybody has been told of it isn't news. If it turns out to be one of ours, that it's
	// there is.
	untold, err := t.devicesWhere(ctx, ids, `d.untold`)
	if err != nil {
		return err
	}
	for _, ev := range t.events {
		if visitors[ev.GetDeviceId()] {
			quieten(ev)
		} else if untold[ev.GetDeviceId()] && outbox.AboutOneDevice(ev) {
			ev.Baseline = true
		}
	}
	return nil
}

// keptAmong returns which of the visitors with events mean something to people. Those are no visitors to them. ours are
// those that somebody has said belong here: only they can turn up in the office without anybody hearing of it. A note, a
// tag or an alert doesn't say that, and a visitor can bring about an alert by itself.
func (t *Tx) keptAmong(ctx context.Context, ch *identity.Changes) (kept, ours map[string]bool, err error) {
	var ids []string
	for _, ev := range ch.Events {
		if ev.Visitor || !ev.VisitorSince.IsZero() {
			ids = append(ids, string(ev.Device))
		}
	}
	if kept, err = t.devicesWhere(ctx, ids, `(is_kept(d.org_id, d.device_id) OR d.alerted_until > now())`); err != nil {
		return nil, nil, err
	}
	ours, err = t.devicesWhere(ctx, ids, `(d.known OR d.kind = 'infrastructure' OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = d.org_id AND i.device_id = d.device_id))`)
	return kept, ours, err
}

func (t *Tx) devicesWhere(ctx context.Context, ids []string, condition string) (map[string]bool, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	slices.Sort(ids)
	rows, _ := t.Query(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2) AND `+condition, t.org, slices.Compact(ids))
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("inventory: finding out which devices are visitors: %w", err)
	}
	found := map[string]bool{}
	for _, id := range list {
		found[id] = true
	}
	return found, nil
}
