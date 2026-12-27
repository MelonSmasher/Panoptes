package server

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// unreadAfter is how long a login can be kept back until people are told that nobody reads the device. Two devices
// often have one address for some minutes, such as while somebody replaces one with the other.
const unreadAfter = 15 * time.Minute

// singleUnreadAfter is how long an approved single device can go without a successful reading
// before device.single_unread is emitted once.
const singleUnreadAfter = time.Hour

// eyeSilent is how long an eye can say nothing until it counts as offline, the same as in internal/api.
const eyeSilent = 2 * time.Minute

// tellUnread has people told when nobody reads a device because its login is kept back, and when it's read again. Its
// eye doesn't even try, so no reading fails, and nobody would hear of it otherwise. If somebody has excluded the
// address, or has its network left alone, they know, and an eye that nobody has let in is news of its own. While it isn't clear whether a device is still
// the one at its address, nobody waits for a login: that's looked at, and has its own news.
func (f *Finisher) tellUnread(ctx context.Context) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		// Several processes can look at the same time, and only one of them changes a row.
		rows, err := tx.Query(ctx, `
			UPDATE infrastructure_snmp s SET withheld_told = NOT withheld_told
			FROM infrastructure_devices d LEFT JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id
			WHERE d.org_id = s.org_id AND d.infrastructure_device_id = s.infrastructure_device_id AND CASE WHEN withheld_told
				-- One that doesn't answer gets its login back now and then, to see whether it's there again. It's only read once it has answered.
				THEN s.withheld = '' AND NOT EXISTS (SELECT 1 FROM infrastructure_unanswered_days u LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
						WHERE u.org_id = s.org_id AND u.infrastructure_device_id = s.infrastructure_device_id AND u.at > coalesce(t.answered_at, '-infinity'))
					OR d.poller_eye_id IS NULL OR d.displaced_at IS NOT NULL
				ELSE NOT `+mayuse.Elsewhere("e.org_id", "e.eye_id")+` AND s.withheld NOT IN ('', $2, $3, $4) AND s.withheld_since < now() - $1::interval AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL
					-- It was silent, and is only back in service because it had no way back. That's no news, until there's a sign of it.
					AND NOT `+mayuse.NoSign("d")+` END
			RETURNING s.org_id, d.infrastructure_device_id, d.name, coalesce(e.eye_id, ''), coalesce(e.name, ''), s.withheld, s.withheld_since, withheld_told, d.displaced_at IS NOT NULL,
				(`+mayuse.VersionInUse("s")+`) = 'v2c', ARRAY(SELECT m::text FROM unnest(s.approved_macs) m), coalesce(`+mayuse.CurrentMAC("d.org_id", "d.address_space_id", "d.address")+`::text, '')`,
			unreadAfter, string(mayuse.Excluded), string(mayuse.NotLetIn), string(mayuse.LeftAlone))
		if err != nil {
			return fmt.Errorf("enroll: looking for devices that nobody reads: %w", err)
		}
		var all []*eventsv1.Event
		var org, id, name, eye, eyeName string
		var why mayuse.Reason
		var since *time.Time
		var gone, displaced bool
		about := mayuse.About{Record: true}
		if _, err := pgx.ForEachRow(rows, []any{&org, &id, &name, &eye, &eyeName, &why, &since, &gone, &displaced, &about.V2C, &about.Approved, &about.Current}, func() error {
			ev := &eventsv1.Event{OrgId: org, OccurredAt: timestamppb.Now()}
			switch {
			case gone:
				ev.Detail = &eventsv1.Event_SwitchUnread{SwitchUnread: &eventsv1.SwitchUnread{
					InfrastructureDeviceId: id, Name: name, EyeId: eye, EyeName: eyeName, Why: why.Because(about), Help: why.Help(about), Since: timestamppb.New(*since),
				}}
			case eye == "" || displaced:
				return nil // somebody has taken it from its eye, or other hardware is there now, so it isn't read again
			default:
				ev.Detail = &eventsv1.Event_SwitchReadAgain{SwitchReadAgain: &eventsv1.SwitchReadAgain{InfrastructureDeviceId: id, Name: name}}
			}
			all = append(all, ev)
			return nil
		}); err != nil {
			return fmt.Errorf("enroll: looking for devices that nobody reads: %w", err)
		}
		return Tell(ctx, tx, all)
	})
}

// tellSingleUnread emits device.single_unread once when an approved single device has gone an hour
// without a successful reading, and device.single_read_again once it is read again, in the same
// transaction as flipping unread_told on single_approvals.
func (f *Finisher) tellSingleUnread(ctx context.Context) error {
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		// In the same order as everybody else. What somebody has right now is for the next look.
		rows, err := tx.Query(ctx, `
			WITH due AS (
				SELECT org_id, device_id FROM single_approvals WHERE CASE WHEN unread_told
					THEN last_read_at IS NOT NULL AND last_read_at > now() - $1::interval
					ELSE NOT `+mayuse.Elsewhere("single_approvals.org_id", "single_approvals.eye_id")+` AND coalesce(last_read_at, issued_at) <= now() - $1::interval END
				ORDER BY org_id COLLATE "C", device_id COLLATE "C" FOR NO KEY UPDATE SKIP LOCKED
			)
			UPDATE single_approvals sa SET unread_told = NOT unread_told
			FROM due, eyes e LEFT JOIN eye_heartbeats h ON h.org_id = e.org_id AND h.eye_id = e.eye_id
			WHERE sa.org_id = due.org_id AND sa.device_id = due.device_id AND e.org_id = sa.org_id AND e.eye_id = sa.eye_id
			RETURNING sa.org_id, sa.device_id, e.eye_id, e.name, sa.auth_failed, sa.withheld,
				sa.auth_refusal_count, coalesce(sa.last_read_at, sa.issued_at), h.heartbeat, coalesce(h.received_at < now() - $2::interval, false), sa.unread_told,
				NOT EXISTS (SELECT FROM bindings b WHERE b.org_id = sa.org_id AND b.device_id = sa.device_id AND b.closed_at IS NULL AND b.address_space_id = sa.address_space_id AND b.ip = sa.ip)
					AND EXISTS (SELECT FROM bindings b WHERE b.org_id = sa.org_id AND b.device_id = sa.device_id AND b.closed_at IS NULL AND NOT b.contested)`,
			singleUnreadAfter, eyeSilent)
		if err != nil {
			return fmt.Errorf("enroll: looking for unread single devices: %w", err)
		}
		var all []*eventsv1.Event
		var org, devID, eyeID, eyeName string
		var authFailed, offline, gone, moved bool
		var withheld mayuse.Reason
		var authRefusals int
		var since time.Time
		var hbRaw []byte
		if _, err := pgx.ForEachRow(rows, []any{&org, &devID, &eyeID, &eyeName, &authFailed, &withheld, &authRefusals, &since, &hbRaw, &offline, &gone, &moved}, func() error {
			ev := &eventsv1.Event{OrgId: org, DeviceId: proto.String(devID), OccurredAt: timestamppb.Now()}
			if gone {
				ev.Detail = &eventsv1.Event_DeviceSingleUnread{DeviceSingleUnread: &eventsv1.DeviceSingleUnread{
					EyeId:   eyeID,
					EyeName: eyeName,
					Why:     singleUnreadReason(devID, authFailed, moved, offline, withheld, authRefusals, hbRaw),
					Since:   timestamppb.New(since),
				}}
			} else {
				ev.Detail = &eventsv1.Event_DeviceSingleReadAgain{DeviceSingleReadAgain: &eventsv1.DeviceSingleReadAgain{}}
			}
			all = append(all, ev)
			return nil
		}); err != nil {
			return fmt.Errorf("enroll: looking for unread single devices: %w", err)
		}
		return Tell(ctx, tx, all)
	})
}

// singleUnreadReason goes by the same order as the device's page.
func singleUnreadReason(deviceID string, authFailed, moved, offline bool, withheld mayuse.Reason, authRefusals int, hbRaw []byte) string {
	if authFailed {
		return "the SNMP login was refused"
	}
	if moved {
		return "it has a new address, and somebody has to say on its page that it's still the same device"
	}
	if withheld != "" {
		if w := withheld.Because(mayuse.About{Record: true, Single: true}); w != "" {
			return w
		}
	}
	if offline { // and what it said last is from before that
		return "its eye is offline"
	}
	if len(hbRaw) > 0 {
		hb := &eyev1.Heartbeat{}
		if proto.Unmarshal(hbRaw, hb) == nil {
			for _, p := range hb.GetSingleDeviceProblems() {
				if p.GetDeviceId() == deviceID {
					if msg := strings.TrimRight(strings.TrimSpace(p.GetMessage()), "."); msg != "" {
						return msg
					}
					break
				}
			}
		}
	}
	if authRefusals > 0 {
		return "the SNMP login was refused"
	}
	return "no reading received for an hour"
}

// tellNetworkChange reports once per eye, even when several interfaces change.
// Silence and an inconclusive check are neither a departure nor a return.
func (f *Finisher) tellNetworkChange(ctx context.Context) error {
	if !f.Configs.TellsNetworks {
		return nil
	}
	return pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			UPDATE eye_heartbeats h SET elsewhere_told = NOT h.elsewhere_told
			FROM eyes e
			WHERE e.org_id = h.org_id AND e.eye_id = h.eye_id AND h.received_at >= now() - $1::interval
				AND CASE WHEN h.elsewhere_told THEN EXISTS (
					SELECT FROM eye_network_reports r WHERE r.org_id = h.org_id AND r.eye_id = h.eye_id AND r.state = 'own')
				ELSE `+mayuse.Elsewhere("h.org_id", "h.eye_id")+` AND EXISTS (
					SELECT FROM eye_network_reports r WHERE r.org_id = h.org_id AND r.eye_id = h.eye_id
					AND r.state = 'another' AND r.since <= now() - interval '30 minutes') END
			RETURNING h.org_id, e.eye_id, e.name, e.site_id, h.elsewhere_told`, eyeSilent)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*eventsv1.Event, error) {
			ev := &eventsv1.Event{OccurredAt: timestamppb.Now()}
			u := &eventsv1.EyeNetworkChange{}
			var away bool
			if err := row.Scan(&ev.OrgId, &u.EyeId, &u.Name, &u.SiteId, &away); err != nil {
				return nil, err
			}
			if away {
				ev.Detail = &eventsv1.Event_EyeElsewhere{EyeElsewhere: u}
			} else {
				ev.Detail = &eventsv1.Event_EyeBack{EyeBack: u}
			}
			return ev, nil
		})
		if err != nil {
			return err
		}
		return Tell(ctx, tx, all)
	})
}
