package api

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

// Only an explicit choice undoes a deletion, including in a backup taken before the choice.
const chooseAgain = `WITH chosen AS (
	DELETE FROM deleted_gear WHERE org_id = $1 AND deleted_gear_id = ANY ($2) RETURNING org_id, deleted_gear_id)
	INSERT INTO gear_chosen_again SELECT * FROM chosen ON CONFLICT DO NOTHING`

// readingGear is what somebody does who has to confirm who they are for it.
const readingGear = "having gear read with the logins of its network"

// gearIsOnlyListed is why nobody can have gear read yet, although the page can show what it would look like.
const gearIsOnlyListed = "Panoptes only lists gear for now, and doesn't read any by itself"

var errNetworkChanged = refuse(connect.CodeAborted, "somebody has changed the network or its logins meanwhile; look at the list again")

// canBeGuessed says whether credentials have a passphrase that whoever gets one signed message can find by trying.
func canBeGuessed(c *enrollv1.SnmpCredentials) bool {
	u := c.GetUser()
	if u == nil {
		return false
	}
	n := utf8.RuneCountInString(u.GetAuthPassphrase())
	if u.GetPrivPassphrase() != "" { // without encryption, there's only one
		n = min(n, utf8.RuneCountInString(u.GetPrivPassphrase()))
	}
	return n < longPassphrase
}

func errGuessed(login string) error {
	return refuse(connect.CodeInvalidArgument, "%s has a passphrase with fewer than %d characters, which can be guessed by whoever gets one message that's signed with it; choose a longer one, or say that you know", login, longPassphrase)
}

// ReadGear implements the service.
func (s infrastructureService) ReadGear(ctx context.Context, req *connect.Request[apiv1.ReadGearRequest]) (*connect.Response[apiv1.ReadGearResponse], error) {
	who, id := caller(ctx), req.Msg.GetManagementNetworkId()
	if !s.cfg.ReadsGear {
		return nil, refuse(connect.CodeFailedPrecondition, "%s", gearIsOnlyListed)
	}
	if max(len(req.Msg.GetChoices()), len(req.Msg.GetHandOverKeys())) > maxGear {
		return nil, refuse(connect.CodeInvalidArgument, "that's more than %d at once", maxGear)
	}
	wants := map[string]bool{}
	for _, c := range req.Msg.GetChoices() {
		if _, twice := wants[c.GetKey()]; twice || c.GetKey() == "" {
			return nil, refuse(connect.CodeInvalidArgument, "each choice has the key of something in the list, once")
		}
		wants[c.GetKey()] = c.GetRead()
	}
	resp := &apiv1.ReadGearResponse{}
	gearChanged := false
	err := s.changeSwitch(ctx, who.orgID, func(tx pgx.Tx) error {
		resp.Reading, resp.Changed, gearChanged = 0, nil, false // it can be the second try
		m, err := getManagementNetwork(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		n, err := s.loadGearNetwork(ctx, tx, who.orgID, m, &gearRound{})
		if err != nil {
			return err
		}
		if m.GetLeftAloneAt() != nil || n.revision() != req.Msg.GetNetworkRevision() {
			return errNetworkChanged
		}
		if !slices.ContainsFunc(n.logins, func(l gearLogin) bool { return l.v3 }) {
			return refuse(connect.CodeFailedPrecondition, "none of the network's logins is for SNMPv3; add one first")
		}
		list, err := s.gearIn(ctx, tx, who.orgID, n)
		if err != nil {
			return err
		}
		// Where the network goes on by itself, nobody has to press first. In the hour after a restore, that's so as well, and a press is only about
		// what it's about.
		first := m.GetReadsByItselfSince() == nil && !m.GetGoesOn()
		// After the first press, it goes to whatever turns up. Leaving something alone sends it nowhere.
		reads := len(req.Msg.GetTryAgainLoginIds()) > 0 || slices.Contains(slices.Collect(maps.Values(wants)), true) || len(req.Msg.GetHandOverKeys()) > 0
		sends := first || reads
		if i := slices.IndexFunc(n.logins, func(l gearLogin) bool { return l.short }); i >= 0 && sends && !req.Msg.GetShortPassphrasesAccepted() {
			return errGuessed(n.logins[i].name)
		}
		left := map[string]bool{}
		for key := range wants {
			left[key] = true
		}
		// Somebody has deleted it, and wants it after all. That's meant for all of it, wherever it is.
		forget := func(deleted []string) error {
			if len(deleted) == 0 {
				return nil
			}
			tag, err := tx.Exec(ctx, chooseAgain, who.orgID, deleted)
			if err != nil {
				return fmt.Errorf("having deleted gear read again: %w", err)
			}
			gearChanged = gearChanged || tag.RowsAffected() > 0
			return nil
		}
		chosen := func(f *find, wanted string) error {
			asNew := wanted == "read" && f.GetState() == apiv1.GearState_GEAR_STATE_UNCLEAR
			if asNew {
				// It was still being looked at whether it has moved. Now it's looked at again, as a device of its own.
				if _, err := tx.Exec(ctx, `UPDATE gear_tries SET state = 'unclear', ended_at = $4 WHERE org_id = $1 AND management_network_id = $2 AND ip = ANY ($3) AND state = 'trying'`, who.orgID, id, f.at, s.now()); err != nil {
					return fmt.Errorf("ending a try: %w", err)
				}
			}
			if wanted == "read" {
				if err := forget(f.deleted); err != nil {
					return err
				}
			}
			if err := s.remember(ctx, tx, who.orgID, id, f, wanted, asNew, who.id); err != nil {
				return err
			}
			return nil
		}
		var over []string
		for _, f := range list {
			if f.GetHandOverKey() != "" && slices.Contains(req.Msg.GetHandOverKeys(), f.GetHandOverKey()) {
				over = append(over, f.GetRecord().GetId())
				if err := forget(f.deletedItself); err != nil {
					return err
				}
			}
		}
		if len(over) < len(req.Msg.GetHandOverKeys()) {
			return errNetworkChanged
		}
		if _, err := tx.Exec(ctx, `UPDATE infrastructure_devices SET hand_over_at = $3 WHERE org_id = $1 AND infrastructure_device_id = ANY ($2)`, who.orgID, over, s.now()); err != nil {
			return fmt.Errorf("having gear handed over to its network: %w", err)
		}
		read, alone := 0, 0
		for _, f := range list {
			if f.GetKey() == "" {
				continue
			}
			want, shown := wants[f.GetKey()]
			delete(left, f.GetKey())
			switch {
			case shown && want:
				err = chosen(f, "read")
				read++
			case shown:
				err = chosen(f, "leave")
				alone++
			case first && n.choice(f).wanted == "":
				// It has turned up since, or isn't as it was. Nobody has looked at it like this.
				if err = chosen(f, "wait"); len(wants) > 0 {
					resp.Changed = append(resp.Changed, f.Gear)
				}
			}
			if err != nil {
				return err
			}
		}
		if len(left) > 0 && !first {
			// Nobody can say which ones those were. The answer has the whole list, as it is now.
			for _, f := range list {
				if _, shown := wants[f.GetKey()]; !shown && f.GetKey() != "" && f.GetTicked() {
					resp.Changed = append(resp.Changed, f.Gear)
				}
			}
		}
		// After a restore, a login from before the backup only goes on if somebody has something read with it. Leaving something alone doesn't say that.
		if reads {
			if _, err := tx.Exec(ctx, `UPDATE management_networks SET outdated_logins = '{}', outdated_eyes = '{}' WHERE org_id = $1 AND management_network_id = $2 AND outdated <> ''`, who.orgID, id); err != nil {
				return fmt.Errorf("having gear read with the login of a backup: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE management_networks SET reads_since = coalesce(reads_since, $3) WHERE org_id = $1 AND management_network_id = $2 AND NOT goes_on AND outdated = ''`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("having gear in a management network read: %w", err)
		}
		// It's remembered when that was, or those who have turned it down until now would pause it again right away.
		if _, err := tx.Exec(ctx, `INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by)
			SELECT org_id, management_network_id, login_id, $4, $4, 0, 0 FROM management_network_logins WHERE org_id = $1 AND management_network_id = $2 AND login_id = ANY ($3)
			ON CONFLICT (org_id, management_network_id, login_id) DO UPDATE SET since = EXCLUDED.since, until = EXCLUDED.until, times = 0, refused_by = 0`, who.orgID, id, req.Msg.GetTryAgainLoginIds(), s.now()); err != nil {
			return fmt.Errorf("having a login tried again: %w", err)
		}
		if m, err = getManagementNetwork(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		t := &tender{infrastructureService: s, tx: tx, org: who.orgID, at: s.now(), eyes: map[string]bool{}, round: &gearRound{}}
		// Too many can have turned a login down since the last round. Then this doesn't try it on anything new either.
		if err := t.pause(ctx); err != nil {
			return err
		}
		paused := t.asked
		if _, err := t.startIn(ctx, m); err != nil {
			return err
		}
		if t.asked = paused; len(paused) > 0 { // the next round tells the rest, but finds nothing to pause any more
			if err := t.tellPeople(ctx); err != nil {
				return err
			}
		}
		// What's read already, and was kept back until now, can have its login again.
		for _, eye := range m.GetSettings().GetEyeIds() {
			t.eyes[eye] = true
		}
		if err := t.tellThem(ctx); err != nil {
			return err
		}
		resp.Reading = uint32(read) //nolint:gosec // at most maxGear
		if resp.Now, err = s.gearList(ctx, tx, who.orgID, m, &gearRound{}); err != nil {
			return err
		}
		details := map[string]any{"read": read, "left_alone": alone}
		if len(over) > 0 {
			details["handed_over"] = len(over)
		}
		return s.record(ctx, tx, logged{"management_network.gear_chosen", id, m.GetSettings().GetCidr(), details})
	})
	if err != nil {
		return nil, err
	}
	if gearChanged {
		s.syncDeletedGear(ctx, who.orgID)
	}
	s.log.InfoContext(ctx, "somebody has chosen which gear is read", "management_network", id, "read", resp.GetReading(), "by", who.id)
	return connect.NewResponse(resp), nil
}

// remember saves what somebody has said about something in the list of a management network. Without wanted, it forgets what
// was said before.
func (s infrastructureService) remember(ctx context.Context, tx pgx.Tx, orgID, network string, f *find, wanted string, asNew bool, by string) error {
	at, mac := f.at[0], f.mac
	if f.trace != nil {
		mac = "" // that's another one's, see about
	}
	if f.target.ip.IsValid() {
		at = f.target.ip
	}
	// Whatever was said about its address when nobody knew its MAC address is over with this.
	about := []string{}
	for _, at := range f.at {
		about = append(about, at.String())
	}
	if wanted == "" {
		about = append(about, f.about())
	}
	if _, err := tx.Exec(ctx, `DELETE FROM gear_choices WHERE org_id = $1 AND management_network_id = $2 AND about = ANY ($3)`, orgID, network, about); err != nil {
		return fmt.Errorf("saving what somebody wants read: %w", err)
	}
	if wanted == "" {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO gear_choices (org_id, management_network_id, about, ip, mac, engine_id, wanted, as_new, chosen_at, chosen_by, despite) VALUES ($1, $2, $3, $4, nullif($5, '')::macaddr, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (org_id, management_network_id, about) DO UPDATE SET ip = EXCLUDED.ip, engine_id = EXCLUDED.engine_id, wanted = EXCLUDED.wanted, as_new = EXCLUDED.as_new, chosen_at = EXCLUDED.chosen_at, chosen_by = EXCLUDED.chosen_by, despite = EXCLUDED.despite`,
		orgID, network, f.about(), at, mac, f.target.engine, wanted, asNew, s.now(), by, append([]netip.Addr{}, f.despite...)); err != nil {
		return fmt.Errorf("saving what somebody wants read: %w", err)
	}
	return nil
}

// movedFrom forgets that whatever is at a device's old address is to be read. Somebody has said that of the device while nobody knew its MAC address, and
// it's read elsewhere from now on. What was said after it had last answered there is about something else, and that it's to be left alone stays. Call
// it before anything is read at the new address.
func movedFrom(ctx context.Context, tx pgx.Tx, orgID, id, space string, at netip.Addr) error {
	if _, err := tx.Exec(ctx, `DELETE FROM gear_choices c USING management_networks n WHERE c.org_id = $1 AND c.wanted = 'read' AND c.mac IS NULL AND c.ip = $4
			AND n.org_id = $1 AND n.management_network_id = c.management_network_id AND n.address_space_id = $3
			AND NOT EXISTS (SELECT 1 FROM infrastructure_state s WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND s.answered_at < c.chosen_at)`, orgID, id, space, at); err != nil {
		return fmt.Errorf("forgetting what was said about a device's old address: %w", err)
	}
	return nil
}
