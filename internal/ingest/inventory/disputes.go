package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const (
	// agreed is for how long two eyes mustn't disagree about anything new for their next disagreement
	// to be told again.
	agreed = 24 * time.Hour
	// tellAfter is how long to wait before telling, so that it can be said how much it's about.
	tellAfter = 5 * time.Minute
)

// writeDisputes notes about what reporters contradict each other. Two switches that one eye reads are
// a matter of the network, and not of two eyes, so that only shows on the devices' pages.
func (t *Tx) writeDisputes(ctx context.Context, ch *identity.Changes) error {
	for _, d := range ch.Disputes {
		var eyes [2]string
		if err := t.QueryRow(ctx, `SELECT `+eyeOf("$2")+`, `+eyeOf("$3"), t.org, d.Reporters[0], d.Reporters[1]).Scan(&eyes[0], &eyes[1]); err != nil {
			return fmt.Errorf("inventory: finding out which eyes contradict each other: %w", err)
		}
		if eyes[0] == "" || eyes[1] == "" {
			continue // they've been taken away
		}
		devices := []string{}
		if d.Device != "" { // a virtual gateway isn't one
			devices = append(devices, string(d.Device))
		}
		var ip *netip.Addr
		if d.Addr != (identity.AddrKey{}) {
			ip = &d.Addr.IP
			if d.Other != "" {
				devices = append(devices, string(d.Other))
			}
			if _, err := t.Exec(ctx, `INSERT INTO address_disputes (org_id, address_space_id, ip, device_id, other_device_id, eye_id, other_eye_id, started_at)
				VALUES ($1, $2, $3, nullif($4, ''), nullif($5, ''), $6, $7, $8) ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET device_id = EXCLUDED.device_id,
					other_device_id = EXCLUDED.other_device_id, eye_id = EXCLUDED.eye_id, other_eye_id = EXCLUDED.other_eye_id, started_at = EXCLUDED.started_at`,
				t.org, d.Addr.Space, d.Addr.IP, string(d.Device), string(d.Other), eyes[0], eyes[1], d.At); err != nil {
				return fmt.Errorf("inventory: noting a disputed address: %w", err)
			}
			for _, id := range devices {
				t.Touch(identity.DeviceID(id))
			}
		}
		if eyes[0] == eyes[1] {
			continue
		}
		a, b := min(eyes[0], eyes[1]), max(eyes[0], eyes[1])
		if _, err := t.Exec(ctx, `INSERT INTO eye_disagreements AS o (org_id, eye_id, other_eye_id, since, last_at, addresses, names, address_space_id, ip, device_ids)
			VALUES ($1, $2, $3, $4, $4, CASE WHEN $6::inet IS NULL THEN 0 ELSE 1 END, CASE WHEN $6::inet IS NULL THEN 1 ELSE 0 END, nullif($5, ''), $6, $7)
			ON CONFLICT (org_id, eye_id, other_eye_id) DO UPDATE SET
				since = CASE WHEN o.last_at < EXCLUDED.since - $8::interval THEN EXCLUDED.since ELSE o.since END, last_at = greatest(o.last_at, EXCLUDED.last_at),
				addresses = CASE WHEN o.last_at < EXCLUDED.since - $8::interval THEN 0 ELSE o.addresses END + EXCLUDED.addresses, names = CASE WHEN o.last_at < EXCLUDED.since - $8::interval THEN 0 ELSE o.names END + EXCLUDED.names,
				told_at = CASE WHEN o.last_at < EXCLUDED.since - $8::interval THEN NULL ELSE o.told_at END,
				address_space_id = CASE WHEN o.last_at < EXCLUDED.since - $8::interval OR o.ip IS NULL THEN EXCLUDED.address_space_id ELSE o.address_space_id END,
				ip = CASE WHEN o.last_at < EXCLUDED.since - $8::interval OR o.ip IS NULL THEN EXCLUDED.ip ELSE o.ip END,
				device_ids = CASE WHEN o.last_at < EXCLUDED.since - $8::interval OR o.ip IS NULL THEN EXCLUDED.device_ids ELSE o.device_ids END`,
			t.org, a, b, d.At, string(d.Addr.Space), ip, devices, agreed); err != nil {
			return fmt.Errorf("inventory: noting that two eyes disagree: %w", err)
		}
	}
	return nil
}

// eyeOf is the eye that a reporter's word is put down to, or none.
func eyeOf(arg string) string {
	return `coalesce((SELECT eye_id FROM eyes WHERE org_id = $1 AND eye_id = ` + arg + `),
		(SELECT poller_eye_id FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ` + arg + `), '')`
}

// TellDisagreements says which eyes contradict each other, once for each two of them.
func (t *Tx) TellDisagreements(ctx context.Context, now time.Time) error {
	rows, _ := t.Query(ctx, `UPDATE eye_disagreements d SET told_at = $2 FROM eyes a, eyes b
		WHERE d.org_id = $1 AND d.told_at IS NULL AND d.since <= $3 AND a.org_id = $1 AND a.eye_id = d.eye_id AND b.org_id = $1 AND b.eye_id = d.other_eye_id
		RETURNING a.site_id, a.eye_id, a.name, b.site_id, b.eye_id, b.name, d.addresses, d.names, coalesce(d.address_space_id, ''), d.ip, d.device_ids, d.since`, t.org, now, now.Add(-tellAfter))
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.EyeDisagreement, error) {
		a, b := &eventsv1.EyeDisagreement_Side{}, &eventsv1.EyeDisagreement_Side{}
		out := &eventsv1.EyeDisagreement{Eyes: []*eventsv1.EyeDisagreement_Side{a, b}}
		var ip *netip.Addr
		var since time.Time
		err := row.Scan(&a.SiteId, &a.EyeId, &a.EyeName, &b.SiteId, &b.EyeId, &b.EyeName, &out.Addresses, &out.Names, &out.AddressSpaceId, &ip, &out.DeviceIds, &since)
		if ip != nil {
			out.Ip = ip.AsSlice()
		}
		out.Since = timestamppb.New(since)
		return out, err
	})
	if err != nil {
		return fmt.Errorf("inventory: looking for eyes that disagree: %w", err)
	}
	for _, d := range list {
		t.Event(&eventsv1.Event{OccurredAt: timestamppb.New(now), Detail: &eventsv1.Event_EyeDisagreement{EyeDisagreement: d}})
	}
	return nil
}
