package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// When a login is changed, each device that takes it goes on with the one that worked last, until it has answered to the
// new one. Its eye tries that, remembers it, and says so in its heartbeats: see SnmpLoginChange. Only then the server
// forgets the old one, and the eye gets a config without it.

// loginChange is how far a device is, as the database has it. Without an ID, it has its login.
type loginChange struct {
	id string
	at *time.Time
	// old says that the one that worked last may still be used.
	old bool
	// withheld is why its eye doesn't have the login that it's read with, and next the same for the new one, while there are two.
	withheld, next mayuse.Reason
	// approved are its MAC addresses that a community string may go to.
	approved []string
	// v2c is for the login that it's read with, and answered says that it has answered since it was given this one.
	v2c, answered bool
}

// waitingDevices is loginDevices, with why those that don't have their new login yet don't.
func (s infrastructureService) waitingDevices(ctx context.Context, q db.Querier, orgID string) ([]loginDevice, error) {
	devices, err := loginDevices(ctx, q, orgID)
	if err != nil {
		return nil, err
	}
	changing := map[string]bool{} // by login
	waits := func(d loginDevice) bool { return d.login != "" && d.change.id != "" && !d.GetOutOfService() }
	for _, d := range devices {
		if waits(d) {
			changing[d.login] = true
		}
	}
	if len(changing) == 0 {
		return devices, nil
	}
	list, err := s.listEyes(ctx, q, orgID, "")
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		switch {
		case waits(d):
			i := slices.IndexFunc(list, func(e *eyeRow) bool { return e.eye.GetEyeId() == d.GetPoller().GetId() })
			var eye *eyeRow
			if i >= 0 {
				eye = list[i]
			}
			d.Waiting = d.change.waiting(d.GetInfrastructureDeviceId(), d.access.GetVersion() == "v2c", eye)
		case changing[d.login] && !d.GetOutOfService() && !d.change.answered:
			// Or it would count as one that has taken the new one. It isn't read with an old one either.
			d.Waiting = &apiv1.SnmpLogin_Waiting{OldStopped: true, Why: "it hasn't answered since it got this login", Help: "see what its own entry here says"}
		}
	}
	return devices, nil
}

// waiting says why a device doesn't have its new login yet, by what its eye said last. That somebody has to set it there, and
// that it's tried once an hour, goes for all of them, so the page says it once, and not for each device. nextV2C is for the new
// login. Either of the two can be kept back for a reason of its own, and each of those has something else that helps.
func (c loginChange) waiting(id string, nextV2C bool, eye *eyeRow) *apiv1.SnmpLogin_Waiting {
	var why, help []string
	says := func(w, h string) { why, help = append(why, w), append(help, h) }
	kept := func(which string, r mayuse.Reason, v2c bool) {
		// Only one that isn't read would be read again by itself.
		about := mayuse.About{Record: !c.old || c.withheld != mayuse.Yes, V2C: v2c, Approved: c.approved}
		says(which+" isn't sent, because "+r.Because(about), r.Help(about))
	}
	w := &apiv1.SnmpLogin_Waiting{Since: timestamp(c.at), OldStopped: !c.old}
	name, it := "its eye "+eyeName(eye), "it"
	defer func() { w.Why, w.Help = inSentences(why), inSentences(help) }()
	switch {
	case eye == nil:
		says("nobody reads it, so nobody can try", "choose an eye for it")
		return w
	case c.withheld != mayuse.Yes && (!c.old || c.next == c.withheld):
		kept("its login", c.withheld, c.v2c)
		return w
	}
	if c.withheld != mayuse.Yes {
		kept("its old login", c.withheld, c.v2c)
		it = "the new one"
	}
	if c.old && c.next != mayuse.Yes {
		kept("its new login", c.next, nextV2C)
	}
	switch eye.eye.GetState() {
	case apiv1.EyeState_EYE_STATE_ONLINE, apiv1.EyeState_EYE_STATE_DEGRADED:
	case apiv1.EyeState_EYE_STATE_REVOKED:
		says(name+" has been shut out, so nobody reads it", "choose another eye for it")
		return w
	default:
		says(name+" is offline, and tries "+it+" once it's back", "start that eye again")
		return w
	}
	said := eye.reported.GetLoginChanges()
	i := slices.IndexFunc(said, func(l *eyev1.LoginChange) bool { return l.GetInfrastructureDeviceId() == id && l.GetChangeId() == c.id })
	w.ReadWithOld = c.old && c.withheld == mayuse.Yes && (i < 0 || said[i].GetReadsWithOld())
	if c.old && c.next != mayuse.Yes {
		return w // nobody tries it before that's over
	}
	if i < 0 {
		if v := eye.reported.GetAppliedConfig().GetVersion(); v > 0 && v >= eye.eye.GetNewestConfigVersion() {
			says("the program of "+name+" is too old to try "+it, "update the eye")
			return w
		}
		says(name+" hasn't got "+it+" yet", "")
		return w
	}
	l := said[i]
	if at := timeOf(l.GetTriedAt()); at != nil {
		w.TriedAt = timestamp(at)
	}
	switch {
	case l.GetWorked():
		says("it has just taken "+it, "")
	case l.GetProblem() != nil:
		says(or(cut(l.GetProblem().GetMessage()), "it didn't work, and the eye doesn't say why"), "")
	default:
		says(name+" hasn't tried "+it+" yet", "")
	}
	return w
}

// inSentences puts sentences without a period behind each other, and leaves out empty ones.
func inSentences(all []string) string {
	all = slices.DeleteFunc(all, func(one string) bool { return one == "" })
	for i := 1; i < len(all); i++ {
		all[i] = capitalized(all[i])
	}
	return strings.Join(all, ". ")
}

func eyeName(e *eyeRow) string {
	if e == nil {
		return ""
	}
	return e.eye.GetName()
}

// dropCommunities forgets the community strings of the VRFs of those devices that take SNMPv3 now.
func dropCommunities(ctx context.Context, tx pgx.Tx, orgID string, ids ...string) error {
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_vrfs v SET snmp_community = NULL FROM infrastructure_snmp i
		WHERE v.org_id = $1 AND v.infrastructure_device_id = ANY ($2) AND i.org_id = v.org_id AND i.infrastructure_device_id = v.infrastructure_device_id AND i.version = 'v3'`, orgID, ids); err != nil {
		return fmt.Errorf("changing the login of a device: %w", err)
	}
	return nil
}

// forgetOldLogins forgets which engine has signed with a login that isn't used any more, on the devices that take this one.
func forgetOldLogins(ctx context.Context, tx pgx.Tx, orgID, login string) error {
	rows, _ := tx.Query(ctx, `SELECT infrastructure_device_id FROM infrastructure_snmp WHERE org_id = $1 AND login_id = $2 AND login_copy = credentials AND login_change_id IS NOT NULL AND old_credentials IS NULL`, orgID, login)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking who has only a new login: %w", err)
	}
	return forgetEngine(ctx, tx, orgID, false, true, ids...)
}

// settleLogins ends the change of a login for the devices that have answered to the new one, as their eye says.
func (h *heartbeats) settleLogins(ctx context.Context, beat *bus.Heartbeat) error {
	var ids, changes []string
	for _, l := range beat.GetLoginChanges() {
		if l.GetWorked() && len(ids) < maxStatuses {
			ids, changes = append(ids, l.GetInfrastructureDeviceId()), append(changes, l.GetChangeId())
		}
	}
	if len(ids) == 0 {
		return nil
	}
	var some bool
	const its = `FROM unnest($3::text[], $4::text[]) n (id, change), infrastructure_devices d
		WHERE d.org_id = $1 AND d.poller_eye_id = $2 AND d.infrastructure_device_id = n.id AND s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id AND s.login_change_id = n.change`
	if err := h.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_snmp s WHERE EXISTS (SELECT 1 `+its+`))`, beat.OrgID, beat.EyeID, ids, changes).Scan(&some); err != nil || !some {
		return err // mostly it's from before its new config
	}
	return pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		// Somebody can change the login again at this moment. Then it's another change, and this says nothing about it.
		if err := server.LockSettings(ctx, tx, beat.OrgID); err != nil {
			return err
		}
		// Ingest writes to the same devices, in the order in which they were read.
		if err := lockSwitches(ctx, tx, beat.OrgID); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `UPDATE infrastructure_snmp s SET login_change_id = NULL, login_changed_at = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL, next_withheld = NULL
			`+its+` RETURNING s.infrastructure_device_id`, beat.OrgID, beat.EyeID, ids, changes)
		done, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil || len(done) == 0 {
			return err
		}
		if err := dropCommunities(ctx, tx, beat.OrgID, done...); err != nil {
			return err
		}
		// It's the same device, and it has just answered to this login. If that it's read well were forgotten too, each network that was made
		// because of it would lose its eye until the next reading.
		if err := forgetEngine(ctx, tx, beat.OrgID, false, false, done...); err != nil {
			return err
		}
		h.log.InfoContext(ctx, "devices have taken their new login", "eye", beat.EyeID, "devices", len(done))
		return h.tellEyes(ctx, tx, beat.OrgID, beat.EyeID)
	})
}
