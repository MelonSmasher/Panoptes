package server

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
)

// unreadAfter is how long a login can be kept back until people are told that nobody reads the device. Two devices
// often have one address for some minutes, such as while somebody replaces one with the other.
const unreadAfter = 15 * time.Minute

// tellUnread has people told when nobody reads a device because its login is kept back, and when it's read again. Its
// eye doesn't even try, so no reading fails, and nobody would hear of it otherwise. If somebody has excluded the
// address, they know, and an eye that nobody has let in is news of its own. While it isn't clear whether a device is still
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
				ELSE s.withheld NOT IN ('', $2, $3) AND s.withheld_since < now() - $1::interval AND d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL END
			RETURNING s.org_id, d.infrastructure_device_id, d.name, coalesce(e.eye_id, ''), coalesce(e.name, ''), s.withheld, s.withheld_since, withheld_told, d.displaced_at IS NOT NULL,
				(`+mayuse.VersionInUse("s")+`) = 'v2c', ARRAY(SELECT m::text FROM unnest(s.approved_macs) m), coalesce(`+mayuse.CurrentMAC("d.org_id", "d.address_space_id", "d.address")+`::text, '')`,
			unreadAfter, string(mayuse.Excluded), string(mayuse.NotLetIn))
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
