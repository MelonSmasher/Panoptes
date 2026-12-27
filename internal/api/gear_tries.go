package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// How gear in a management network gets read, once somebody has pressed there:
//
//  1. Something is found that a login of the network may go to. It becomes a try: one eye, one address, one login, and
//     only the SNMPv3 engine that has answered there.
//  2. The eye takes a first look. Ingest keeps what it says beside the try, and nowhere else.
//  3. Its hardware says which device it is: a new one, one that has moved here, another address of one that's read, or
//     nobody can tell, and then a person has to. Only after that it has a history.
//
// All of it happens in one transaction at a time, under the lock of the settings.

const (
	// tendEvery is how often somebody looks what has come of the tries, and what's new.
	tendEvery = 30 * time.Second
	// eyeAsks is how often an eye sends a login to something that doesn't answer. After that, it leaves it alone until it's told of another try.
	eyeAsks = 3
	// answerWithin is how long an eye has to get an answer, with its own three tries, and lookWithin how long after the
	// first answer it's waited for the rest.
	answerWithin, lookWithin = 20 * time.Minute, 30 * time.Minute
	// unitsWithin is how long after the interfaces a device has to say what it's made of. Many can't.
	unitsWithin = 5 * time.Minute
	// decideWithin is how long it can take to find out whether something has moved.
	decideWithin = 24 * time.Hour
	// oneAtATime is how long something waits for another one with the same engine ID.
	oneAtATime = time.Hour
	// triesAtOnce is how many there can be in one organization, so that a network full of gear isn't asked all at once, and
	// triesInNetwork in one network: whoever announces many devices there doesn't hold up the others.
	triesAtOnce, triesInNetwork = 20, 5
	// refusedByMany different devices within refusedWithin pause a login.
	refusedByMany, refusedWithin = 5, time.Hour
	// triesKept is how long it's remembered what was tried where nothing answers any more.
	triesKept = 90 * 24 * time.Hour
	// refusalsKept is the same for all but the last ones where something still does.
	refusalsKept = 365 * 24 * time.Hour
)

// pauses are how long a login is paused, the first time and those after it.
var pauses = []time.Duration{time.Hour, 4 * time.Hour, 24 * time.Hour}

// keepTending has gear read by itself where somebody has pressed, until ctx ends.
func (s *Server) keepTending(ctx context.Context) {
	if s.cfg.Configs == nil {
		return
	}
	last := ""
	for {
		if err := s.TendGear(ctx); err != nil && ctx.Err() == nil {
			if text := err.Error(); text != last {
				s.log.WarnContext(ctx, "gear can't be read by itself for now; still trying", "error", err)
				last = text
			}
		} else {
			last = ""
			if !s.cfg.ReadsGear {
				return // what was being tried has ended, and nothing else begins
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(tendEvery):
		}
	}
}

// TendGear looks once, in all organizations, what has come of the tries, and begins those that are due. If reading gear is
// switched off, it only ends them: there can be some in a database that comes from where it was on.
func (s *Server) TendGear(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT org_id FROM management_networks WHERE (reads_since IS NOT NULL OR v2c_sent_by_itself_since IS NOT NULL) AND $1
		UNION SELECT org_id FROM gear_tries WHERE state = 'trying' OR NOT put_away UNION SELECT org_id FROM management_networks WHERE (goes_on OR widened_at IS NOT NULL) AND left_alone_at IS NULL AND reads_since IS NULL AND $1
		UNION SELECT org_id FROM infrastructure_devices WHERE poller_eye_id IS NOT NULL AND out_of_service_at IS NULL AND $1
		UNION SELECT org_id FROM infrastructure_devices WHERE by_network AND out_of_service_at IS NULL AND $1 ORDER BY 1`, s.cfg.ReadsGear)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for gear to read: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		changed := false
		gone, err := infrastructureService{s}.goneFrom(ctx, s.pool, org)
		if err != nil {
			problems = append(problems, err)
			continue
		}
		err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			changed = false
			t, err := infrastructureService{s}.newTender(ctx, tx, org)
			if err != nil {
				return err
			}
			t.round.gone, t.round.hasGone = gone, true
			if !s.cfg.ReadsGear {
				return t.endAll(ctx)
			}
			if err := t.tend(ctx); err != nil {
				return err
			}
			changed = t.gearChanged
			return nil
		})
		if err == nil && changed {
			s.syncDeletedGear(ctx, org)
		}
		problems = append(problems, err)
	}
	return errors.Join(problems...)
}

// tender does it for one organization, in one transaction.
type tender struct {
	infrastructureService
	tx    pgx.Tx
	org   string
	at    time.Time
	eyes  map[string]bool // whose configs are something else now
	asked []gearQuestion  // what people have to be told
	// ended is how the last try has ended that was looked at, or "" if it goes on.
	ended string
	// round is what's read once for all networks.
	round *gearRound
	// back is what has come back into service by itself.
	back []returnedGear
	// devices are all that are known since keepParts, and index finds among them. Nothing changes them after that but tries. See settle.
	devices []knownGear
	index   *hardware.Index
	// gearChanged says that something was recognized that somebody has deleted.
	gearChanged bool
}

// newTender takes the locks that it needs, in the order in which everybody does.
func (s infrastructureService) newTender(ctx context.Context, tx pgx.Tx, org string) (*tender, error) {
	if err := server.LockSettings(ctx, tx, org); err != nil {
		return nil, err
	}
	if err := lockSwitches(ctx, tx, org); err != nil {
		return nil, err
	}
	return &tender{infrastructureService: s, tx: tx, org: org, at: s.now(), eyes: map[string]bool{}, round: &gearRound{tending: true}}, nil
}

// endAll ends every try, and takes the logins for them from the eyes.
func (t *tender) endAll(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `SELECT DISTINCT eye_id FROM gear_tries WHERE org_id = $1 AND (state = 'trying' OR NOT put_away)`, t.org)
	eyes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for tries that have to end: %w", err)
	}
	for _, eye := range eyes {
		t.eyes[eye] = true
	}
	if err := t.exec(ctx, "ending all tries", `UPDATE gear_tries SET state = CASE WHEN state = 'trying' THEN 'dropped' ELSE state END, why = CASE WHEN state = 'trying' THEN 'Panoptes doesn''t read gear by itself any more' ELSE why END,
		ended_at = coalesce(ended_at, $2), put_away = true WHERE org_id = $1 AND (state = 'trying' OR NOT put_away)`, t.at); err != nil {
		return err
	}
	return t.tellThem(ctx)
}

func (t *tender) tend(ctx context.Context) error {
	// Check existing answers before moving a switch or promoting a first look, including after a rollback.
	eyes, err := deletion.RecognizeGear(ctx, t.tx, t.org)
	if err != nil {
		return err
	}
	t.gearChanged = len(eyes) > 0
	for _, eye := range eyes {
		if eye != "" {
			t.eyes[eye] = true
		}
	}
	after, err := t.restoredLately(ctx)
	if err != nil {
		return err
	}
	const goingOn = "going on after a restore"
	sure := true
	for _, step := range []struct {
		what string
		do   func(context.Context) error
		// first says that nothing may be tried unless this has worked.
		first bool
	}{
		{goingOn, t.goOn, false}, {"making networks for gear that was set up by hand", t.makeNetworks, true}, {"looking for gear without an eye", t.noneWithoutAnEye, false}, {"giving other hardware entries of its own", t.giveOwnEntries, false}, {"taking gear from its eyes that isn't there any more", t.leaveDisplaced, false}, {"ending tries", t.end, true}, {"finding out what has answered", t.decide, false},
		{"finding out who has the history of a stack", t.keepParts, false}, {"pausing logins", t.pause, true}, {"starting tries", t.start, false}, {"reading gear over SNMPv2c by itself", t.sendV2C, false}, {"naming gear by what it calls itself", t.nameByItself, false}, {"forgetting old tries", t.forget, false}, {"asking people", t.tellPeople, false}, {"telling people what's back", t.tellBack, false},
	} {
		if after && slices.Contains([]string{goingOn, "making networks for gear that was set up by hand", "starting tries", "reading gear over SNMPv2c by itself"}, step.what) {
			continue // in an hour, then
		}
		if (step.what == "starting tries" || step.what == "reading gear over SNMPv2c by itself") && !sure {
			continue // in the next round, then
		}
		if worked, err := t.worked(ctx, step.what, "", step.do); err != nil {
			return err
		} else if step.first && !worked {
			sure = false
		}
	}
	// Whoever writes incomplete configs again sees to an eye that can't be told now.
	for _, eye := range slices.Sorted(maps.Keys(t.eyes)) {
		told := false
		if err := t.alone(ctx, "telling an eye", eye, func(ctx context.Context) error {
			if err := t.tellPollers(ctx, t.tx, t.org, eye); err != nil {
				return err
			}
			told = true
			return nil
		}); err != nil {
			return err
		}
		if !told {
			if err := t.exec(ctx, "noting that an eye has to be told", `UPDATE eyes SET config_incomplete_since = coalesce(config_incomplete_since, now()) WHERE org_id = $1 AND eye_id = $2`, eye); err != nil {
				return err
			}
		}
	}
	return nil
}

// alone does something about one thing, or one step of the round. If that goes wrong, nothing of it stays, it's logged,
// and the round goes on: one device that can't be worked on must not keep all others from being looked after. It only
// returns an error if there's no going on, because the connection is gone or the program ends.
func (t *tender) alone(ctx context.Context, what, about string, do func(context.Context) error) error {
	_, err := t.worked(ctx, what, about, do)
	return err
}

// worked is alone, and says whether it has.
func (t *tender) worked(ctx context.Context, what, about string, do func(context.Context) error) (bool, error) {
	outer, eyes, asked, back := t.tx, maps.Clone(t.eyes), len(t.asked), len(t.back)
	err := pgx.BeginFunc(ctx, outer, func(tx pgx.Tx) error {
		t.tx = tx
		return do(ctx)
	})
	t.tx = outer
	if err == nil {
		return true, nil
	}
	if ctx.Err() != nil || outer.Conn().IsClosed() {
		return false, err
	}
	t.eyes, t.asked, t.back = eyes, t.asked[:min(asked, len(t.asked))], t.back[:min(back, len(t.back))]
	t.log.ErrorContext(ctx, "something about gear in a management network went wrong, and is left out this time", "what", what, "about", about, "error", err)
	return false, nil
}

// tellThem is for a call that somebody has made. There, everything works, or nothing does.
func (t *tender) tellThem(ctx context.Context) error {
	return t.tellPollers(ctx, t.tx, t.org, slices.Sorted(maps.Keys(t.eyes))...)
}

func (t *tender) exec(ctx context.Context, what, sql string, args ...any) error {
	if _, err := t.tx.Exec(ctx, sql, append([]any{t.org}, args...)...); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

// logged writes a row about what nobody has done, but Panoptes itself.
func (t *tender) logged(ctx context.Context, r logged) error {
	return t.writeLogged(ctx, t.tx, t.org, "nobody", "", "", r)
}

// refusedFor is for how long the readings of a device can be refused because nobody knows whether they're its own. After
// that, it's looked at anew.
const refusedFor = time.Hour

// noneWithoutAnEye sees to it that everything that's read because of a network is read, or looked for. What has an eye can
// have it taken away by a person, and then it isn't up to the network any more. So if one has none, that's a mistake of
// ours, whatever became of its history. If its eye doesn't look after the network any more, or nobody lets it in, another
// one takes over. And if an eye reads one, and nothing it says is taken for its own, it's looked at anew.
func (t *tender) noneWithoutAnEye(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `UPDATE infrastructure_devices d SET poller_eye_id = e.eye_id
		FROM infrastructure_devices o, LATERAL (SELECT y.eye_id FROM management_networks m JOIN management_network_eyes y USING (org_id, management_network_id)
			WHERE m.org_id = $1 AND m.address_space_id = o.address_space_id AND m.cidr >>= o.address AND NOT `+mayuse.Elsewhere("$1", "y.eye_id")+`
				AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = y.eye_id AND k.revoked_at IS NULL AND k.approved)
				-- Nobody has said for a network that was made by itself which eyes get which login. So it's one that has this one there already.
				AND (NOT m.by_itself OR y.eye_id = coalesce(o.poller_eye_id, o.last_poller_eye_id)
					OR EXISTS (SELECT 1 `+mayuse.ReaderOfGear("$1")+` AND d.poller_eye_id = y.eye_id AND s.login_id = (SELECT i.login_id FROM infrastructure_snmp i WHERE i.org_id = $1 AND i.infrastructure_device_id = o.infrastructure_device_id)))
			ORDER BY y.eye_id = coalesce(o.poller_eye_id, o.last_poller_eye_id) DESC NULLS LAST,
				-- Whoever pressed for SNMPv2c where an eye checks who has the address hasn't agreed to one that can't. Such a login isn't
				-- sent until somebody presses again: see pressed_attached.
				EXISTS (SELECT 1 FROM infrastructure_snmp n WHERE n.org_id = $1 AND n.infrastructure_device_id = o.infrastructure_device_id AND n.pressed_attached)
					AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = y.eye_id AND r.address_space_id = o.address_space_id AND r.kind = 'attached' AND r.cidr >>= o.address) DESC, (SELECT max(a.answered_at) FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = o.address_space_id AND a.ip = o.address AND a.eye_id = y.eye_id) DESC NULLS LAST,
				y.eye_id COLLATE "C" LIMIT 1) e
		WHERE d.org_id = $1 AND o.org_id = $1 AND o.infrastructure_device_id = d.infrastructure_device_id AND d.by_network AND `+inventory.InService("d")+`
			AND (d.poller_eye_id IS NULL OR NOT EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = o.poller_eye_id AND k.revoked_at IS NULL AND k.approved)
				OR NOT EXISTS (SELECT 1 FROM management_networks m JOIN management_network_eyes y USING (org_id, management_network_id) WHERE m.org_id = $1 AND m.address_space_id = o.address_space_id AND m.cidr >>= o.address AND y.eye_id = o.poller_eye_id))
		RETURNING d.infrastructure_device_id, e.eye_id, coalesce(o.poller_eye_id, '')`, t.org)
	type found struct{ ID, Eye, Before string }
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[found])
	if err != nil {
		return fmt.Errorf("looking for devices without an eye: %w", err)
	}
	for _, d := range all {
		t.eyes[d.Eye] = true
		if d.Before != "" {
			t.eyes[d.Before] = true
			t.log.InfoContext(ctx, "the eye of a switch isn't one of its network any more, or nobody lets it in, so another one reads it", "infrastructure_device", d.ID, "eye", d.Eye, "before", d.Before)
			continue
		}
		t.log.ErrorContext(ctx, "nobody read a switch that should be read, which is a mistake in Panoptes; it's read again", "infrastructure_device", d.ID, "eye", d.Eye)
	}
	rows, _ = t.tx.Query(ctx, `UPDATE infrastructure_devices d SET displaced_at = $2 WHERE d.org_id = $1 AND d.by_network AND d.poller_eye_id IS NOT NULL AND `+inventory.InService("d")+`
			-- Nobody can look over SNMPv3 who that is. What's at its address is up to whoever presses for it.
			AND NOT EXISTS (SELECT 1 FROM infrastructure_snmp n WHERE n.org_id = $1 AND n.infrastructure_device_id = d.infrastructure_device_id AND (`+mayuse.VersionInUse("n")+`) <> 'v3')
			AND EXISTS (SELECT 1 FROM infrastructure_state s WHERE s.org_id = $1 AND s.infrastructure_device_id = d.infrastructure_device_id AND s.answered_at < $3)
			AND EXISTS (SELECT 1 FROM collection_coverage c WHERE c.org_id = $1 AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND c.eye_id = d.poller_eye_id AND c.last_ok AND c.last_ok_started_at > $3
				AND c.last_ok_started_at > coalesce((SELECT max(h.identity_at) FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = d.infrastructure_device_id), 'epoch') -- it can have been looked at anew just now
				AND c.method = 'snmp_interfaces') -- the rest is refused until these have been read, and says nothing
			-- Without that, nobody could look at it anew.
			AND EXISTS (SELECT 1 FROM management_networks m WHERE m.org_id = $1 AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address AND m.reads_since IS NOT NULL)
		RETURNING d.infrastructure_device_id`, t.org, t.at, t.at.Add(-refusedFor))
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for devices whose readings are refused: %w", err)
	}
	for _, id := range ids {
		t.log.WarnContext(ctx, "it isn't clear whether a switch is still the same, so it's looked at anew", "infrastructure_device", id)
	}
	return nil
}

// leaveDisplaced takes the devices from their eyes that aren't at their addresses any more, by what ingest has read
// there. Whoever is there now is looked at as if it were new, and so is whatever turns up with their hardware.
func (t *tender) leaveDisplaced(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `SELECT n.infrastructure_device_id, n.name, host(n.address), n.address_space_id, n.poller_eye_id, n.other_at IS NOT NULL,
			EXISTS (SELECT 1 FROM infrastructure_hardware h WHERE h.org_id = n.org_id AND h.infrastructure_device_id = n.infrastructure_device_id AND h.part_since IS NOT NULL)
		FROM infrastructure_devices n WHERE n.org_id = $1 AND n.by_network AND n.displaced_at IS NOT NULL AND n.poller_eye_id IS NOT NULL ORDER BY 1`, t.org)
	type gone struct {
		ID, Name, Address, Space, Eye string
		Other, Split                  bool
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[gone])
	if err != nil {
		return fmt.Errorf("taking devices from their eyes that aren't there any more: %w", err)
	}
	for _, d := range all {
		if err := t.alone(ctx, "taking a device from its eye", d.ID, func(ctx context.Context) error {
			if err := t.exec(ctx, "taking a device from its eye", `UPDATE infrastructure_devices SET poller_eye_id = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, d.ID); err != nil {
				return err
			}
			t.eyes[d.Eye] = true
			if d.Split {
				return t.readPart(ctx, d.ID, d.Name, d.Eye)
			}
			// What an earlier try has found out at this address was about something else.
			if err := t.exec(ctx, "forgetting who was at an address", `DELETE FROM gear_tries WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND state <> 'trying'`, d.Space, d.Address); err != nil {
				return err
			}
			if !d.Other {
				return nil // it's probably still there, and all that's asked is what
			}
			if err := t.logged(ctx, logged{"switch.displaced", d.ID, d.Name, map[string]any{"address": d.Address}}); err != nil {
				return err
			}
			t.log.InfoContext(ctx, "another device answers at the address of a switch", "infrastructure_device", d.ID, "eye", d.Eye)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// readPart has the part of a split stack read on that answers at the old address, as a device of its own, by the same eye
// and with the same login: that was approved there. If somebody has said that it's never asked for what could restart it, that
// goes for the part as well. That it's asked anyway doesn't: whoever said so meant another device. Which part the history goes on with is decided later, see keepParts.
func (t *tender) readPart(ctx context.Context, id, name, eye string) error {
	d := &infrastructure{id: db.NewID(), eye: eye, profile: "auto", port: mayuse.Port}
	x := &access{}
	if err := t.tx.QueryRow(ctx, `SELECT d.site_id, d.address_space_id, d.address, coalesce(s.login_id, ''), CASE s.careful_neighbors WHEN 'never' THEN 'never' ELSE '' END FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.infrastructure_device_id = $2`, t.org, id).Scan(&d.site, &d.space, &d.address, &x.login, &d.careful); err != nil {
		return fmt.Errorf("reading how a stack is read: %w", err)
	}
	d.address = d.address.Unmap()
	if err := t.useLogin(ctx, t.tx, t.org, x); err != nil {
		return err
	}
	var err error
	if d.name, err = t.freeName(ctx, answeredTry{name: name + " (part)", Found: hardware.Found{Answer: hardware.Answer{At: d.address}}}); err != nil {
		return err
	}
	if err := t.save(ctx, t.tx, t.org, d, x); err != nil {
		return err
	}
	for _, q := range []struct{ what, sql string }{
		{"noting why a part is read", `UPDATE infrastructure_devices SET by_network = true WHERE org_id = $1 AND infrastructure_device_id = $3 AND $2 <> ''`},
		{"noting what a stack has split into", `UPDATE infrastructure_devices SET split_into = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`},
		{"noting whom a login is for", `UPDATE infrastructure_snmp n SET engine_id = o.engine_id FROM infrastructure_snmp o WHERE n.org_id = $1 AND n.infrastructure_device_id = $3 AND o.org_id = $1 AND o.infrastructure_device_id = $2`},
		{"noting what a part is made of", `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, identity_at, serial_numbers, port_macs, engine_id)
			SELECT h.org_id, $3, h.part_since, h.part_since, h.part_since, h.part_serials, h.part_ports, s.engine_id FROM infrastructure_hardware h JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 AND h.part_since IS NOT NULL ORDER BY h.first_at DESC LIMIT 1`},
	} {
		if err := t.exec(ctx, q.what, q.sql, id, d.id); err != nil {
			return err
		}
	}
	t.log.InfoContext(ctx, "a stack has split, and the part at its address is read on", "infrastructure_device", id, "part", d.id, "eye", eye)
	return t.logged(ctx, logged{"switch.displaced", id, name, map[string]any{"address": d.address.String(), "part": d.name}})
}

// end ends the tries whose login may not go there any more, and those that nobody has answered.
func (t *tender) end(ctx context.Context) error {
	tries, err := mayuse.Tries(ctx, t.tx, t.org, "")
	if err != nil {
		return err
	}
	for _, x := range tries {
		why, err := t.whyNot(ctx, x)
		if err != nil {
			return err
		}
		if why == "" {
			continue
		}
		if err := t.alone(ctx, "ending a try", x.ID, func(ctx context.Context) error { return t.finish(ctx, x.ID, x.Eye, "dropped", why, "") }); err != nil {
			return err
		}
	}
	// Once the eye has said of each of its questions that there was no answer, none is on its way any more. That takes a few minutes. If that doesn't
	// arrive, nobody knows, and it's waited for longer.
	rows, _ := t.tx.Query(ctx, `SELECT g.try_id, g.eye_id FROM gear_tries g WHERE g.org_id = $1 AND g.state = 'trying' AND g.answered_at IS NULL AND (g.made_at < $2
		OR (SELECT count(*) FROM collection_runs r WHERE r.org_id = $1 AND r.target_kind = 'device' AND r.target = g.try_id AND r.method = 'snmp_system' AND r.eye_id = g.eye_id AND NOT r.complete AND r.errors -> 0 ->> 'code' = 'timeout') >= $3)`, t.org, t.at.Add(-answerWithin), eyeAsks)
	type silent struct{ ID, Eye string }
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[silent])
	if err != nil {
		return fmt.Errorf("looking for tries that nobody has answered: %w", err)
	}
	for _, x := range all {
		if err := t.finish(ctx, x.ID, x.Eye, "silent", "", ""); err != nil {
			return err
		}
	}
	// Ingest has ended the others, and their eyes still have the login for them.
	rows, _ = t.tx.Query(ctx, `SELECT DISTINCT eye_id FROM gear_tries WHERE org_id = $1 AND state <> 'trying' AND NOT put_away`, t.org)
	eyes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("looking for tries that have ended: %w", err)
	}
	for _, eye := range eyes {
		t.eyes[eye] = true
	}
	return t.exec(ctx, "putting tries away", `UPDATE gear_tries SET put_away = true WHERE org_id = $1 AND state <> 'trying' AND NOT put_away`)
}

// singleTryDroppedWhy is why a management-network try is dropped when the device or address is read as a single device.
const singleTryDroppedWhy = "it's read as a printer, battery backup or storage box"

// whyNot says why a try can't go on, or "".
func (t *tender) whyNot(ctx context.Context, x mayuse.Try) (string, error) {
	p, err := t.round.planOf(ctx, t.tx, t.org)
	if err != nil {
		return "", err
	}
	if x.SingleApproved {
		return singleTryDroppedWhy, nil
	}
	if x.Stale {
		return "somebody has entered something else for the login", nil
	}
	x.Unreachable = p.unreadable(x.Eye, x.At, x.Space, "its address space")
	return mayuse.MayTry(x).Because(mayuse.About{}), nil
}

// finish ends one.
func (t *tender) finish(ctx context.Context, id, eye, state, why, like string) error {
	t.eyes[eye], t.ended = true, state
	return t.exec(ctx, "ending a try", `UPDATE gear_tries SET state = $3, why = $4, looks_like = nullif($5, ''), ended_at = $6, put_away = true WHERE org_id = $1 AND try_id = $2`, id, state, why, like, t.at)
}

// answered is a try that something has answered.
type answeredTry struct {
	id, eye, login, name, network, site, space string
	mac                                        string     // only when it's its own, not that of a switch seen here before
	handOver                                   string     // the device that's to be handed over, if it's about that
	handOverAt                                 *time.Time // by which press
	asNew                                      bool
	first, last                                time.Time // when it answered
	interfaces, addresses, units               *time.Time
	hardware.Found
	engine []byte
}

// comesBack says that a network has found it, and that Panoptes took it out of service itself. It finds its way back without a person.
func (k *knownGear) comesBack() bool {
	return k.byNetwork && k.retired != nil && k.split.IsZero() && k.splitInto == ""
}

// knownGear is a device that's read, or was.
type knownGear struct {
	// retired is since when it's out of service, if Panoptes took it out itself.
	retired   *time.Time
	name, eye string
	byNetwork bool
	// away says that nobody reads it at its address for now, because other hardware has signed there, or it isn't clear
	// what's there. hardware.Known.Displaced is only the former.
	away bool
	// handOver is when somebody has pressed to have it handed over to its network. nil: nobody has.
	handOver *time.Time
	// split is since when only a part of it answers at its address. Zero: it's whole.
	split time.Time
	// splitInto is what that part is read as.
	splitInto string
	// partOf is the device that it's a part of, because a person has said so.
	partOf string
	hardware.Known
}

// answeredTries returns what the tries have found that something has answered. which is an SQL condition for the row x, with args from $2 on.
func (t *tender) answeredTries(ctx context.Context, which string, args ...any) ([]answeredTry, error) {
	rows, _ := t.tx.Query(ctx, `SELECT x.try_id, x.eye_id, x.login_id, x.system_name, coalesce(CASE WHEN x.trace_of IS NULL THEN x.mac::text END, ''), x.management_network_id, m.site_id, x.address_space_id, x.as_new, coalesce(x.hand_over, ''), x.hand_over_at, coalesce(x.first_answered_at, x.answered_at), x.answered_at, x.interfaces_at, x.addresses_at, x.units_at,
			x.ip, x.engine_id, coalesce(x.boots, 0), coalesce(x.started_at, 'epoch'), x.serial_numbers, x.port_macs, x.own_addresses,
			-- A try that we've ended ourselves, because of a contest, say, doesn't start its time anew, if it was the same one that
			-- answered then, and nobody else has since.
			(SELECT min(coalesce(e.first_answered_at, e.answered_at)) FROM gear_tries e WHERE e.org_id = $1 AND e.management_network_id = x.management_network_id AND e.address_space_id = x.address_space_id AND e.ip = x.ip AND e.made_at < x.made_at
				AND e.state = 'dropped' AND e.answered_at IS NOT NULL AND e.engine_id = x.engine_id AND e.serial_numbers = x.serial_numbers AND e.port_macs = x.port_macs AND cardinality(x.serial_numbers) > 0
				AND NOT EXISTS (SELECT 1 FROM gear_tries o WHERE o.org_id = $1 AND o.management_network_id = x.management_network_id AND o.address_space_id = x.address_space_id AND o.ip = x.ip AND o.made_at > e.made_at AND o.made_at < x.made_at
					AND (o.state <> 'dropped' OR o.answered_at IS NOT NULL AND (o.engine_id, o.serial_numbers, o.port_macs) IS DISTINCT FROM (x.engine_id, x.serial_numbers, x.port_macs))))
		FROM gear_tries x JOIN management_networks m USING (org_id, management_network_id) WHERE x.org_id = $1 AND x.answered_at IS NOT NULL AND `+which+` ORDER BY x.made_at, x.try_id`, append([]any{t.org}, args...)...)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (a answeredTry, err error) {
		var macs []net.HardwareAddr
		var boots int64
		var waits *time.Time
		if err := row.Scan(&a.id, &a.eye, &a.login, &a.name, &a.mac, &a.network, &a.site, &a.space, &a.asNew, &a.handOver, &a.handOverAt, &a.first, &a.last, &a.interfaces, &a.addresses, &a.units,
			&a.At, &a.engine, &boots, &a.Started, &a.Serials, &macs, &a.Own, &waits); err != nil {
			return a, err
		}
		if waits != nil {
			a.Waits = *waits
		}
		a.At, a.Engine, a.Boots, a.Read = a.At.Unmap(), string(a.engine), uint32(boots), a.first //nolint:gosec // it came from there
		for i := range a.Own {
			a.Own[i] = a.Own[i].Unmap()
		}
		a.Ports, a.Space = macsOf(macs), a.space
		return a, nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading what has answered: %w", err)
	}
	return all, nil
}

// decide says which devices those are that have answered, and gives each its place.
func (t *tender) decide(ctx context.Context) error {
	all, err := t.answeredTries(ctx, "x.state = 'trying'")
	if err != nil {
		return err
	}
	slices.SortFunc(all, answeredFirst)
	// What it has shown counts for the login that it was shown for, if that may still go there. The step that ends tries can
	// have failed for some. Nobody can change that while this holds the lock of the settings.
	tries, err := mayuse.Tries(ctx, t.tx, t.org, "")
	if err != nil {
		return err
	}
	// Whoever has got its place isn't one of the parts that a stack could go on with any more. All others are, also if
	// something went wrong with them, or if they wait.
	placed := map[string]bool{}
	var devices []knownGear
	if len(all) > 0 {
		if err := t.displace(ctx, all); err != nil {
			return err
		}
	}
	for _, a := range all {
		whole := a.interfaces != nil && a.addresses != nil && (a.units != nil || t.at.Sub(*a.interfaces) >= unitsWithin)
		more := !whole && t.at.Sub(a.first) < lookWithin
		// Its ports can say who it is before all the tables have arrived.
		if left, err := t.leftAlone(ctx, a, more); err != nil {
			return err
		} else if left {
			placed[a.id] = true
			continue
		}
		if more {
			continue
		}
		if devices == nil {
			if devices, err = t.known(ctx); err != nil {
				return err
			}
		}
		waiting := slices.DeleteFunc(slices.Clone(all), func(o answeredTry) bool { return placed[o.id] })
		if err := t.amongOthers(ctx, &a, waiting, knownOnes(devices), devices); err != nil {
			return err
		}
		t.ended = ""
		worked, err := t.worked(ctx, "deciding which device it is", a.id+" at "+a.At.String(), func(ctx context.Context) error {
			i := slices.IndexFunc(tries, func(x mayuse.Try) bool { return x.ID == a.id })
			if i < 0 {
				return nil
			}
			if why, err := t.whyNot(ctx, tries[i]); err != nil {
				return err
			} else if why != "" {
				return t.finish(ctx, a.id, a.eye, "dropped", why, "")
			}
			return t.place(ctx, a, devices)
		})
		if err != nil {
			return err
		}
		placed[a.id] = worked && t.ended == "done"
		if !worked || t.ended != "" {
			devices = nil // what's known can be something else now
		}
	}
	return nil
}

// amongOthers fills in what only counts for a part of a stack: what else has answered and has no place yet, and whether everything was looked
// for since the stack has split. Whoever decides about an answer has to go by the same as whoever asks later whether that still holds, or the one
// would call clear what the other can't tell, again and again. waiting is what's being tried and has answered, in the order of answeredFirst,
// and near are the devices that it can be.
func (t *tender) amongOthers(ctx context.Context, a *answeredTry, waiting []answeredTry, near []hardware.Known, devices []knownGear) (err error) {
	if !slices.ContainsFunc(near, func(k hardware.Known) bool { return k.MayBePart(a.Facts) }) {
		return nil // nothing goes by it, and it takes the database a while
	}
	for _, o := range waiting {
		if o.id == a.id {
			continue
		}
		if a.Others = append(a.Others, o.Facts); answeredFirst(o, *a) < 0 {
			a.Before++
		}
	}
	a.Split = splitSince(a.Since(), a.Facts, devices)
	if a.Looked, err = t.looked(ctx, a.Split); err != nil {
		return err
	}
	// The same for a part that answers at the stack's own address, and that has been looked at anew there.
	for i := range devices {
		if k := &devices[i]; a.Looked && k.At == a.At && k.Space == a.Space && k.LessThanHalf(a.Facts) {
			seen, err := t.shownElsewhere(ctx, k.ID, a.Split)
			if err != nil {
				return err
			}
			a.Looked = !seen
		}
	}
	return nil
}

// answeredFirst sorts answers by which of them was there first, also if that was in an earlier try.
func answeredFirst(a, b answeredTry) int {
	return cmp.Or(a.Since().Compare(b.Since()), a.first.Compare(b.first), strings.Compare(a.id, b.id))
}

// knownOnes are the devices that something can be. What a person has made a part of another one isn't one of its own.
func knownOnes(devices []knownGear) (all []hardware.Known) {
	for i := range devices {
		if devices[i].partOf == "" {
			all = append(all, devices[i].Known)
		}
	}
	return all
}

// inVainFor is for how long it's remembered that something was asked again because it was clear what it is, and that this was no use.
const inVainFor = 24 * time.Hour

// settle looks again at what nobody could tell in a network: in each round, with what's known by then about all devices. The stack that it looked
// like can be back with other switches, say, or a printer has the old address, or somebody has put one of two records away. It sends nothing. If
// it's clear now, it's tried again like anything else, and that decides. Otherwise it only says what it looks like now, and why nobody can tell.
//
// It's about what the list calls unclear, and about nothing else: only that is held up by it. So what was tried there last, and what a person has
// said about it, is the same for both. If both have answered at the same time, only a person can say more, and that doesn't change by itself.
func (t *tender) settle(ctx context.Context, n *gearNetwork, list []*find) error {
	type unclear struct {
		*triedAt
		inVain []string
		// may says that somebody could ask it again. If nobody can, what's known about it stays, and a person can still say what it is.
		may bool
	}
	held := map[string]unclear{}
	var ids []string
	for _, f := range list {
		last := n.lastTry(f)
		if f.GetState() != apiv1.GearState_GEAR_STATE_UNCLEAR || last == nil || last.state != "unclear" {
			continue
		}
		u := unclear{triedAt: last, may: n.getsAny(f)}
		for _, x := range n.triesOf(f) {
			// While there's doubt about the clock, no day is over. One that was written while it was ahead says nothing.
			if x.state == "dropped" && x.judgedAs != "" && x.ended != nil && !future(*x.ended, n.now) && n.trusted.Sub(*x.ended) < inVainFor {
				u.inVain = append(u.inVain, x.judgedAs)
			}
		}
		held[last.id], ids = u, append(ids, last.id)
	}
	if len(held) == 0 {
		return nil
	}
	all, err := t.answeredTries(ctx, "x.try_id = ANY ($2)", ids)
	if err != nil {
		return err
	}
	waiting, err := t.answeredTries(ctx, "x.state = 'trying'")
	if err != nil {
		return err
	}
	slices.SortFunc(waiting, answeredFirst)
	if t.devices == nil {
		if t.devices, err = t.known(ctx); err != nil {
			return err
		}
	}
	byID := map[string]*knownGear{}
	for i := range t.devices {
		byID[t.devices[i].ID] = &t.devices[i]
	}
	if t.index == nil {
		t.index = hardware.NewIndex(knownOnes(t.devices))
	}
	for _, a := range all {
		u, near := held[a.id], t.index.Near(a.Found)
		if err := t.amongOthers(ctx, &a, waiting, near, t.devices); err != nil {
			return err
		}
		where, who, why := hardware.Who(a.Found, near, t.at)
		// It has answered a login that isn't the network's any more, or not like this. Another one can show more. But if the device that it
		// looks like has answered since as well, one of them is a copy, and it doesn't become the only one by that.
		if k := byID[who]; u.may && !n.answersNow(u.triedAt) && (k == nil || k.Read.Before(a.Read)) {
			if err := t.askAgain(ctx, n, u.triedAt, "login", "somebody has changed the login, or who may use it, so it can be asked again"); err != nil {
				return err
			}
			continue
		}
		// Nothing about gear that Panoptes took out of service itself changes while it's out, and it has to come back without a person. So it's
		// asked again once a day. People have heard of it already.
		if k := byID[who]; k != nil && k.comesBack() && (where == hardware.OutOfService || where == hardware.Doubtful) {
			if u.may && u.ended != nil && (future(*u.ended, n.now) || n.trusted.Sub(*u.ended) >= askPeopleAfter) {
				if err := t.exec(ctx, "asking again what looks like gear that's out of service", `UPDATE gear_tries SET state = 'dropped', ended_at = $3, judged_as = $4, why = $5 WHERE org_id = $1 AND try_id = $2 AND state = 'unclear'`,
					a.id, t.at, strings.TrimSpace(where.String()+" "+who), "it looked like gear that Panoptes took out of service, so it's asked again"); err != nil {
					return err
				}
			}
			continue
		}
		// What somebody has set by hand doesn't move by itself, however clear that is. See place.
		clear := where == hardware.New || where == hardware.AlsoAt || where == hardware.Moved && byID[who].byNetwork
		if judged := strings.TrimSpace(where.String() + " " + who); clear && u.may && !slices.Contains(u.inVain, judged) {
			if err := t.askAgain(ctx, n, u.triedAt, judged, "it wasn't clear which device it is, and it may be now, so it can be asked again"); err != nil {
				return err
			}
			continue
		}
		switch {
		case where == hardware.Doubtful:
			if strings.Contains(why, "%s") {
				why = fmt.Sprintf(why, byID[who].name)
			}
		case where == hardware.OutOfService:
			why = outOfService(byID[who].name)
		case where == hardware.Moved && !clear:
			why = setByHandElsewhere(byID[who].name)
		default:
			continue // it takes a while to know, or it was no use the last time
		}
		if u.looksLike.GetId() != who || u.why != why {
			if err := t.exec(ctx, "noting what it looks like now", `UPDATE gear_tries SET looks_like = $3, why = $4 WHERE org_id = $1 AND try_id = $2`, a.id, who, why); err != nil {
				return err
			}
		}
	}
	return nil
}

// askAgain has something tried again that nobody could tell. The next try comes five minutes later at the earliest, by every rule. If it waits for
// a person, as chosen, that stays so, and why mustn't promise more. If it's unclear again, people are asked again.
func (t *tender) askAgain(ctx context.Context, n *gearNetwork, x *triedAt, judged, why string) error {
	if err := t.exec(ctx, "having something asked again", `UPDATE gear_tries SET state = 'dropped', ended_at = $3, judged_as = $4, why = $5 WHERE org_id = $1 AND try_id = $2 AND state = 'unclear'`, x.id, t.at, judged, why); err != nil {
		return err
	}
	return t.exec(ctx, "forgetting that people were asked", `DELETE FROM gear_told WHERE org_id = $1 AND management_network_id = $2 AND cause = 'unclear' AND about = $3`, n.GetManagementNetworkId(), x.ip.String())
}

func outOfService(name string) string {
	return fmt.Sprintf("it's %s, which is out of service; bring that back to have it read", name)
}

func setByHandElsewhere(name string) string {
	return fmt.Sprintf("it's %s, whose address was set up by hand; change it in its settings", name)
}

// splitSince is when somebody has first noticed that a stack has split of which this is a part.
func splitSince(first time.Time, part hardware.Facts, devices []knownGear) time.Time {
	for i := range devices {
		k := &devices[i]
		if is, _ := k.HasPart(part); is && !k.split.IsZero() && k.split.Before(first) {
			first = k.split
		}
	}
	return first
}

// looked reports whether everything was looked for since then that can have a part of a stack: each eye that may look in a
// management network has been through all of it, and what it has found there was tried. An eye says whom it couldn't ask:
// wherever somebody is, one of them has to have asked, unless that's excluded.
func (t *tender) looked(ctx context.Context, since time.Time) (all bool, err error) {
	if t.at.Sub(since) < hardware.SplitFor {
		return false, nil // a round only finds what's switched on
	}
	if err := t.tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id) WHERE m.org_id = $1 AND `+server.AsksV3+`
				AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved)
				AND NOT EXISTS (SELECT 1 FROM collection_coverage c WHERE c.org_id = $1 AND c.eye_id = e.eye_id AND c.method = 'engine_discovery' AND c.target = m.management_network_id AND c.cidr = m.cidr
					AND c.last_ok_started_at > $2 AND c.last_ok_completed_at < $3))
			AND NOT EXISTS (SELECT 1 FROM management_networks m JOIN bindings b ON b.org_id = m.org_id AND b.address_space_id = m.address_space_id AND b.ip <<= m.cidr AND b.closed_at IS NULL WHERE m.org_id = $1 AND `+server.AsksV3+`
				AND NOT EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = b.address_space_id) AND x.cidr >>= b.ip)
				-- An installation can have readings from before the runs were kept. The coverage above speaks for those.
				AND EXISTS (SELECT 1 FROM collection_runs r WHERE r.org_id = $1 AND r.method = 'engine_discovery' AND r.target_kind = 'range' AND r.target = m.management_network_id AND r.cidr = m.cidr AND r.complete AND r.started_at > $2)
				AND NOT EXISTS (SELECT 1 FROM collection_runs r JOIN management_network_eyes e ON e.org_id = $1 AND e.management_network_id = m.management_network_id AND e.eye_id = r.eye_id
					WHERE r.org_id = $1 AND r.method = 'engine_discovery' AND r.target_kind = 'range' AND r.target = m.management_network_id AND r.cidr = m.cidr AND r.complete AND r.started_at > $2
						-- A run also skips who can't be asked, such as the eye's own host, and who was asked by a look a moment ago.
						AND (r.asked_all OR NOT r.lists_dropped AND NOT b.ip <<= ANY (r.skipped))))
			AND NOT EXISTS (SELECT 1 FROM gear_tries WHERE org_id = $1 AND state = 'trying' AND answered_at IS NULL)`, t.org, since, t.at.Add(-answerWithin)).Scan(&all); err != nil {
		return false, fmt.Errorf("looking whether all networks were asked: %w", err)
	}
	return all, nil
}

// keepParts has the history of a stack that has split go on with the part at its address, if that's the one.
func (t *tender) keepParts(ctx context.Context) error {
	devices, err := t.known(ctx)
	if err != nil {
		return err
	}
	byID := map[string]*knownGear{}
	for i := range devices {
		byID[devices[i].ID] = &devices[i]
	}
	rows, _ := t.tx.Query(ctx, `SELECT serial_numbers, port_macs FROM gear_tries WHERE org_id = $1 AND state = 'trying' AND answered_at IS NOT NULL`, t.org)
	elsewhere, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (f hardware.Facts, err error) {
		var macs []net.HardwareAddr
		err = row.Scan(&f.Serials, &macs)
		f.Ports = macsOf(macs)
		return f, err
	})
	if err != nil {
		return fmt.Errorf("reading the parts of stacks: %w", err)
	}
	t.devices, t.index = devices, nil
	for _, k := range devices {
		if k.splitInto == "" || k.Here == nil || !k.Displaced || k.Out {
			continue
		}
		// What it says now is what counts, and not what was read when the split was noticed: that may have been its ports only.
		now := byID[k.splitInto]
		if now == nil {
			continue
		}
		k.Here = &now.Facts
		if err := t.alone(ctx, "deciding who has the history of a stack", k.ID, func(ctx context.Context) error {
			// With half of the stack, there can't be a larger part anywhere.
			if n := k.LessThanHalf(*k.Here); n || !hardware.Comparable(hardware.Facts{Serials: k.Serials}, hardware.Facts{Serials: k.Here.Serials}) {
				if all, err := t.looked(ctx, k.split); err != nil {
					return err
				} else if !all || !k.KeepsHere(elsewhere) {
					return nil
				}
				if seen, err := t.shownElsewhere(ctx, k.ID, k.split); err != nil || seen {
					return err
				}
			}
			t.devices = nil
			// The device that the part was read as becomes a part of it, and keeps what was read meanwhile.
			if err := t.exec(ctx, "putting a part of a stack away", `UPDATE infrastructure_devices SET out_of_service_at = $3, same_as = $4, device_id = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, k.splitInto, t.at, k.ID); err != nil {
				return err
			}
			var eye string
			if err := t.tx.QueryRow(ctx, `UPDATE infrastructure_devices d SET displaced_at = NULL, other_at = NULL, split_into = NULL, address = o.address, address_space_id = o.address_space_id, poller_eye_id = o.last_poller_eye_id
			FROM infrastructure_devices o WHERE d.org_id = $1 AND d.infrastructure_device_id = $2 AND o.org_id = $1 AND o.infrastructure_device_id = $3
			RETURNING coalesce(d.poller_eye_id, '')`, t.org, k.ID, k.splitInto).Scan(&eye); err != nil {
				return fmt.Errorf("having the history of a stack go on: %w", err)
			}
			if eye != "" { // also if somebody has taken the part out of service, and its eye reads it again
				t.eyes[eye] = true
			}
			if err := t.exec(ctx, "noting which part of a stack goes on", `UPDATE infrastructure_hardware h SET part_since = NULL, part_serials = '{}', part_ports = '{}',
				serial_numbers = n.serial_numbers, port_macs = n.port_macs, engine_id = n.engine_id, engine_boots = n.engine_boots, engine_started_at = n.engine_started_at, identity_at = n.identity_at
			FROM (SELECT * FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $3 ORDER BY first_at DESC LIMIT 1) n
			WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 AND h.part_since IS NOT NULL`, k.ID, k.splitInto); err != nil {
				return err
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// shownElsewhere says that an eye sees a MAC address of a stack that has split somewhere else, and nothing that's read
// there says that it's its own. That's probably the larger part, also if it hasn't answered with a signature yet. Anybody
// can show a MAC address, though, so that's only waited for as long as for a part, and not once somebody has looked who
// that is.
func (t *tender) shownElsewhere(ctx context.Context, id string, split time.Time) (seen bool, err error) {
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_interfaces i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) JOIN interface_sightings s ON s.org_id = i.org_id AND s.mac = i.mac
		WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND s.last_at > $3 AND s.last_at > d.displaced_at - interval '1 hour' AND $4
			-- At its own address, that's the part that's there.
			AND (s.address_space_id, s.ip) IS DISTINCT FROM (d.address_space_id, d.address)
			AND NOT EXISTS (SELECT 1 FROM gear_tries x WHERE x.org_id = $1 AND x.address_space_id = s.address_space_id AND x.ip = s.ip AND x.ended_at > d.displaced_at AND x.state IN ('refused', 'silent', 'other', 'done', 'joined'))
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices o LEFT JOIN infrastructure_addresses a ON a.org_id = o.org_id AND a.infrastructure_device_id = o.infrastructure_device_id AND a.address_space_id = s.address_space_id AND a.ip = s.ip
				WHERE o.org_id = $1 AND o.poller_eye_id IS NOT NULL AND `+inventory.InService("o")+` AND (o.address_space_id = s.address_space_id AND o.address = s.ip OR a.ip IS NOT NULL)))`, t.org, id, t.at.Add(-inventory.TraceKept), t.at.Sub(split) < hardware.PartAlone).Scan(&seen); err != nil {
		return false, fmt.Errorf("looking where the MAC addresses of a stack are: %w", err)
	}
	return seen, nil
}

func macsOf(list []net.HardwareAddr) (macs []identity.MAC) {
	for _, m := range list {
		if len(m) == 6 {
			macs = append(macs, identity.MAC(m))
		}
	}
	return macs
}

func portTexts(macs []identity.MAC) []string {
	list := []string{}
	for _, m := range macs {
		list = append(list, m.String())
	}
	return list
}

// known are all devices that are read, or were, as they were at their last reading.
func (t *tender) known(ctx context.Context) ([]knownGear, error) {
	// An eye that couldn't get there, or whose host has no guard, hasn't tried: that's a gap, and not silence.
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, coalesce(d.poller_eye_id, ''), d.by_network, coalesce(d.same_as, ''), d.address, d.out_of_service_at IS NOT NULL, CASE WHEN d.retired_after IS NOT NULL AND `+mayuse.NobodyDeleted("d")+` THEN d.out_of_service_at END, d.displaced_at IS NOT NULL, d.displaced_at IS NOT NULL AND d.other_at IS NOT NULL, d.hand_over_at, d.address_space_id,
			coalesce(h.serial_numbers, '{}'), coalesce(h.port_macs, '{}'), h.engine_id, coalesce(h.engine_boots, 0), coalesce(h.engine_started_at, 'epoch'), coalesce((`+mayuse.VersionInUse("s")+`) = 'v3', false) AND h.engine_id IS NOT NULL,
			coalesce(st.answered_at, 'epoch'),
			ARRAY(SELECT a.ip FROM infrastructure_addresses a WHERE a.org_id = $1 AND a.infrastructure_device_id = d.infrastructure_device_id AND a.address_space_id = d.address_space_id),
			greatest((SELECT max(l.looked_at) FROM `+silentLooks+`), (SELECT max(c.last_started_at) FROM collection_coverage c WHERE c.org_id = $1 AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND c.eye_id = d.poller_eye_id
				-- Whoever turns down the login, or is another engine, is somebody. If that has signed, the device is displaced.
				AND NOT c.last_ok AND split_part(c.last_error, ':', 1) = 'timeout' AND coalesce(s.withheld, '') = '' -- or nobody may look there
				-- While somebody else claims its address, that it doesn't answer says nothing.
				AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND b.contested)
				AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until = 'infinity')), 'epoch'),
			coalesce((SELECT max(c.last_started_at) FROM collection_coverage c WHERE c.org_id = $1 AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND c.eye_id = d.poller_eye_id
				AND NOT c.last_ok AND split_part(c.last_error, ':', 1) IN ('auth', 'other_device', 'bad_answer') AND coalesce(s.withheld, '') = ''), 'epoch'),
			-- Somebody else has had its address for a while, as an eye sees it whose host is in that network.
			EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND NOT b.contested AND b.mac IS NOT NULL AND b.device_id IS NOT NULL
				AND b.opened_at <= $2::timestamptz - interval '20 minutes' AND b.last_observed > coalesce(st.answered_at, 'epoch') AND b.device_id IS DISTINCT FROM d.device_id AND NOT b.mac = ANY (coalesce(h.port_macs, '{}'))
				AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = d.infrastructure_device_id AND i.mac = b.mac)
				AND NOT EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until = 'infinity')
				AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)
				-- A stack whose master has failed has another one too. So whoever may read there has to have asked since, and got no signature. If it's
				-- gear that somebody has deleted, that's known already, and nobody asks there any more.
				AND (s.withheld = '`+string(mayuse.Deleted)+`' OR EXISTS (SELECT 1 FROM collection_coverage c WHERE c.org_id = $1 AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND c.eye_id = d.poller_eye_id AND NOT c.last_ok AND c.last_started_at > b.opened_at
					AND coalesce(s.withheld, '') = ''))),
			(SELECT count(DISTINCT x.day) FROM (SELECT l.day FROM `+silentLooks+` UNION ALL SELECT (r.started_at AT TIME ZONE 'UTC')::date FROM collection_runs r WHERE r.org_id = $1 AND r.target_kind = 'device' AND r.target = d.infrastructure_device_id AND r.eye_id = d.poller_eye_id
				AND r.started_at > coalesce(st.answered_at, 'epoch') AND NOT r.complete AND r.errors -> 0 ->> 'code' = 'timeout') x), h.part_since, coalesce(h.part_serials, '{}'), coalesce(h.part_ports, '{}'), coalesce(d.split_into, '')
		FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_state st USING (org_id, infrastructure_device_id)
			LEFT JOIN LATERAL (SELECT * FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) h ON true
		WHERE d.org_id = $1 ORDER BY d.infrastructure_device_id COLLATE "C"`, t.org, t.at)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k knownGear, err error) {
		var macs []net.HardwareAddr
		var engine []byte
		var boots int64
		var split *time.Time
		var part hardware.Facts
		var partMACs []net.HardwareAddr
		if err := row.Scan(&k.ID, &k.name, &k.eye, &k.byNetwork, &k.partOf, &k.At, &k.Out, &k.retired, &k.away, &k.Displaced, &k.handOver, &k.Space, &k.Serials, &macs, &engine, &boots, &k.Started, &k.Signed, &k.Read, &k.Own, &k.Failed, &k.Refused, &k.Replaced, &k.Silent, &split, &part.Serials, &partMACs, &k.splitInto); err != nil {
			return k, err
		}
		k.At, k.Engine, k.Boots, k.Ports = k.At.Unmap(), string(engine), uint32(boots), macsOf(macs) //nolint:gosec // it came from there
		for i := range k.Own {
			k.Own[i] = k.Own[i].Unmap()
		}
		if split != nil {
			part.Ports = macsOf(partMACs)
			k.split, k.Here = *split, &part
		}
		return k, nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading which devices are known: %w", err)
	}
	return list, nil
}

// displace notes of devices that are still asked at their addresses that other hardware has signed there. Its eye has refused to send that
// the device's login. It's done for all before any is given its place: of two that have swapped their addresses, each is known by that not to
// be where it was.
func (t *tender) displace(ctx context.Context, all []answeredTry) error {
	devices, err := t.known(ctx)
	if err != nil {
		return err
	}
	for _, a := range all {
		for i := range devices {
			k := &devices[i]
			if a.handOver != "" || !k.byNetwork || k.away || k.Out || k.partOf != "" || k.At != a.At || k.Space != a.Space || !k.Read.Before(a.last) || hardware.CompareHere(k.Facts, a.Facts) != hardware.Another {
				continue
			}
			if err := t.alone(ctx, "noting that other hardware is at an address", k.ID, func(ctx context.Context) error {
				if err := t.exec(ctx, "noting that other hardware is at an address", `UPDATE infrastructure_devices SET displaced_at = $3, other_at = $3, poller_eye_id = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, k.ID, a.last); err != nil {
					return err
				}
				if k.eye != "" {
					t.eyes[k.eye] = true
				}
				return t.logged(ctx, logged{"switch.displaced", k.ID, k.name, map[string]any{"address": k.At.String()}})
			}); err != nil {
				return err
			}
			k.away = true
		}
	}
	return nil
}

// place gives something that has answered its place.
func (t *tender) place(ctx context.Context, a answeredTry, devices []knownGear) error {
	byID := map[string]*knownGear{}
	var all []hardware.Known
	for i := range devices {
		k := &devices[i]
		byID[k.ID] = k
		if k.partOf == "" {
			all = append(all, k.Known)
		}
	}
	if x, err := t.excludedAmong(ctx, a); err != nil {
		return err
	} else if x.IsValid() {
		if a.handOver != "" {
			// It would be tried again and again. This way, the list says why it stays as it is.
			return t.finish(ctx, a.id, a.eye, "unclear", "its address "+x.String()+" is excluded, and that means the whole device", a.handOver)
		}
		// It says itself that this one is its own too. The list says so, and offers to read it all the same.
		return t.finish(ctx, a.id, a.eye, "dropped", "its address "+x.String()+" is excluded, and that means the whole device", "")
	}
	if a.handOver != "" {
		return t.takeOver(ctx, a, byID[a.handOver])
	}
	// Somebody has seen that the address where it was read is excluded, and has it read at this one all the same.
	for i := range devices {
		k := &devices[i]
		if a.asNew || !k.byNetwork || k.Out || k.At == a.At || hardware.Compare(k.Facts, a.Facts) != hardware.Same {
			continue
		}
		var chosen bool
		if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gear_choices WHERE org_id = $1 AND management_network_id = $2 AND wanted = 'read' AND ip = $3 AND $4::inet = ANY (despite)
				AND chosen_at > (SELECT coalesce(widened_at, 'epoch') FROM management_networks WHERE org_id = $1 AND management_network_id = $2))
			AND EXISTS (SELECT 1 FROM exclusions x WHERE `+mayuse.ExcludesOnly("x", "$5::text", "$4::inet")+`)`, t.org, a.network, a.At, k.At, a.space).Scan(&chosen); err != nil {
			return fmt.Errorf("looking where somebody wants a device read: %w", err)
		}
		if chosen {
			return t.move(ctx, a, k)
		}
	}
	// It wasn't clear what was at the address of a device that's looked for. Now other hardware has signed there.
	for i := range devices {
		k := &devices[i]
		if !k.away || k.Displaced || k.Out || k.At != a.At || k.Space != a.Space || hardware.CompareHere(k.Facts, a.Facts) != hardware.Another {
			continue
		}
		if err := t.exec(ctx, "noting that other hardware is at an address", `UPDATE infrastructure_devices SET other_at = $3 WHERE org_id = $1 AND infrastructure_device_id = $2 AND other_at IS NULL`, k.ID, a.last); err != nil {
			return err
		}
		if err := t.logged(ctx, logged{"switch.displaced", k.ID, k.name, map[string]any{"address": k.At.String()}}); err != nil {
			return err
		}
	}
	where, who, why := hardware.New, "", ""
	if !a.asNew {
		if k, is := hardware.Starting(a.Found, all, a.last); is {
			// Some always say that they've only just started. So that's believed for as long as a stack can take.
			if err := t.tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM gear_tries WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND state = 'dropped' AND judged_as IS NULL AND answered_at IS NOT NULL AND looks_like = $4 AND ended_at BETWEEN $5::timestamptz - interval '2 hours' AND $6)`,
				t.org, a.Space, a.At, k, t.at, t.at.Add(-hardware.StackStarts)).Scan(&is); err != nil {
				return fmt.Errorf("looking since when something has been starting: %w", err)
			}
			if !is {
				k = ""
			}
			if k != "" {
				return t.finish(ctx, a.id, a.eye, "dropped", "it had only just started, and may be a part of "+byID[k].name+", so it's asked again in a few minutes", k)
			}
		}
		where, who, why = hardware.Who(a.Found, all, t.at)
	}
	is := byID[who]
	// A person has said of two that they're one. That holds, also if both answer. The one that goes on is read where it is.
	for i := range devices {
		k := &devices[i]
		kept := byID[k.partOf]
		if a.asNew || kept == nil || kept.Out || kept.away || hardware.Compare(k.Facts, a.Facts) != hardware.Same {
			continue
		}
		if where == hardware.New || where == hardware.Doubtful && who == kept.ID && !kept.Read.Before(a.first) {
			why, help := bothAnswer(kept.name)
			t.ask(gearQuestion{cause: causeMerged, network: a.network, address: a.At.String(), name: a.name, about: kept.ID, why: why, help: help})
			return t.finish(ctx, a.id, a.eye, "joined", why, kept.ID)
		}
	}
	if is != nil && strings.Contains(why, "%s") {
		why = fmt.Sprintf(why, is.name)
	}
	doubt := func(why string) error {
		if len(a.Own) == 0 && where == hardware.Doubtful && is != nil && !is.Out {
			// It can't say whether it has moved. That's looked at again and again, until somebody says what it is.
			if err := t.exec(ctx, "noting that nobody knows which device it is", `UPDATE gear_tries SET why = $3, looks_like = $4 WHERE org_id = $1 AND try_id = $2 AND (why, looks_like) IS DISTINCT FROM ($3::text, $4::text)`, a.id, why, who); err != nil {
				return err
			}
			t.ask(gearQuestion{cause: causeUnclear, network: a.network, address: a.At.String(), name: a.name, about: a.At.String(), why: why, help: "look at it in the list of network gear"})
			return nil
		}
		t.ask(gearQuestion{cause: causeUnclear, network: a.network, address: a.At.String(), name: a.name, about: a.At.String(), why: why, help: "look at it in the list of network gear"})
		return t.finish(ctx, a.id, a.eye, "unclear", why, who)
	}
	if is != nil && is.comesBack() && (where == hardware.OutOfService || where == hardware.Doubtful) {
		return t.answersAgain(ctx, a, is, where, why)
	}
	switch where {
	case hardware.Waiting:
		if part, _ := is.HasPart(a.Facts); part || is.PartOnly(a.Facts) {
			return t.exec(ctx, "noting that a part of a stack waits", `UPDATE gear_tries SET why = $3 WHERE org_id = $1 AND try_id = $2 AND why IS DISTINCT FROM $3::text`, a.id, fmt.Sprintf("it's a part of %s, whose other parts are being looked for", is.name))
		}
		if t.at.Sub(a.first) < decideWithin {
			return nil
		}
		return doubt(fmt.Sprintf("it looks like %s, and no eye has been able to tell whether that has moved", is.name))
	case hardware.New:
		return t.admit(ctx, a)
	case hardware.AlsoAt:
		return t.finish(ctx, a.id, a.eye, "done", "", who)
	case hardware.OutOfService:
		return doubt(outOfService(is.name))
	case hardware.Moved:
		if !is.byNetwork {
			// Its address was set by hand, with the password. Nobody changes that by itself.
			return doubt(setByHandElsewhere(is.name))
		}
		return t.move(ctx, a, is)
	}
	return doubt(why)
}

// leftAlone ends a try whose answer shows that it's something that somebody has deleted, before that gets into the settings again. Until now,
// nobody could know that: an eye that isn't in its network doesn't see its MAC address, say, or it has another one now. What it has said is noted
// with the rest, so that no login goes there again. more says that not all of its tables have arrived.
func (t *tender) leftAlone(ctx context.Context, a answeredTry, more bool) (bool, error) {
	if matched, err := deletion.NoteAnswer(ctx, t.tx, t.org, "", deletion.Heard{Engine: a.engine, Ports: portTexts(a.Ports), Serials: a.Serials, More: more}, a.mac); err != nil || !matched {
		return false, err
	}
	t.gearChanged = true
	if err := t.finish(ctx, a.id, a.eye, "dropped", mayuse.Deleted.Because(mayuse.About{}), ""); err != nil {
		return false, err
	}
	t.log.InfoContext(ctx, "somebody has deleted what has answered, so it's left alone", "address", a.At, "management_network", a.network, "eye", a.eye)
	return true, t.exec(ctx, "forgetting what a deleted device has said", `UPDATE gear_tries SET system_name = '', serial_numbers = '{}', port_macs = '{}', own_addresses = '{}', engine_id = '' WHERE org_id = $1 AND try_id = $2`, a.id)
}

// takeOver has a device that somebody has set by hand looked after by its network from now on. The network's login has
// worked at its address, and somebody has pressed for that. Its own login has worked all the while.
func (t *tender) takeOver(ctx context.Context, a answeredTry, k *knownGear) error {
	switch {
	case k == nil || k.Out || k.byNetwork || k.At != a.At || k.Space != a.Space || k.handOver == nil || a.handOverAt == nil || !k.handOver.Equal(*a.handOverAt):
		return t.finish(ctx, a.id, a.eye, "dropped", "somebody has changed how it's read meanwhile", "")
	case hardware.CompareHere(k.Facts, a.Facts) == hardware.Same, !hardware.Comparable(k.Facts, a.Facts):
		// If there's nothing to compare, both have answered at the same address, and somebody has said that it's that one.
	default:
		return t.finish(ctx, a.id, a.eye, "unclear", "what has answered the network's login there has other hardware than "+k.name, k.ID)
	}
	if err := t.move(ctx, a, k); err != nil {
		return err
	}
	return t.exec(ctx, "handing a device over to its network", `UPDATE infrastructure_devices SET by_network = true, was_by_hand = true, hand_over_at = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`, k.ID)
}

// excludedAmong returns an address of something that has answered that somebody has excluded, if nobody who knew that has
// it read all the same.
func (t *tender) excludedAmong(ctx context.Context, a answeredTry) (ip netip.Addr, err error) {
	err = t.tx.QueryRow(ctx, `SELECT o.ip FROM unnest($2::inet[]) o (ip) JOIN exclusions x ON `+mayuse.ExcludesOnly("x", "$3::text", "o.ip")+`
		WHERE NOT EXISTS (SELECT 1 FROM gear_choices g WHERE g.org_id = $1 AND g.management_network_id = $4 AND g.wanted = 'read' AND g.ip = $5 AND o.ip = ANY (g.despite)
			AND g.chosen_at > (SELECT coalesce(w.widened_at, 'epoch') FROM management_networks w WHERE w.org_id = $1 AND w.management_network_id = $4)) ORDER BY 1 LIMIT 1`, t.org, append([]netip.Addr{}, a.Own...), a.space, a.network, a.At).Scan(&ip)
	if errors.Is(err, pgx.ErrNoRows) {
		return netip.Addr{}, nil
	}
	if err != nil {
		return ip, fmt.Errorf("looking whether a device is excluded: %w", err)
	}
	return ip.Unmap(), nil
}

// access opens the login of a try.
func (t *tender) useTried(ctx context.Context, a answeredTry) (*access, error) {
	x := &access{login: a.login}
	return x, t.useLogin(ctx, t.tx, t.org, x)
}

// admit has something read from now on that nobody has read before.
func (t *tender) admit(ctx context.Context, a answeredTry) error {
	var singleConflict bool
	if err := t.tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM single_approvals sa
		WHERE sa.org_id = $1 AND ((sa.address_space_id = $2 AND (sa.ip = $3::inet OR sa.ip = ANY ($4::inet[])))
			OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = sa.device_id AND b.closed_at IS NULL AND b.address_space_id = $2 AND (b.ip = $3::inet OR b.ip = ANY ($4::inet[])))))`,
		t.org, a.space, a.At, append([]netip.Addr{}, a.Own...)).Scan(&singleConflict); err != nil {
		return fmt.Errorf("looking whether a device is read as a single device: %w", err)
	}
	if singleConflict {
		return t.finish(ctx, a.id, a.eye, "dropped", singleTryDroppedWhy, "")
	}
	x, err := t.useTried(ctx, a)
	if err != nil {
		return err
	}
	d := &infrastructure{id: db.NewID(), site: a.site, space: a.space, eye: a.eye, profile: "auto", address: a.At, port: mayuse.Port}
	if d.name, err = t.freeName(ctx, a); err != nil {
		return err
	}
	if err := t.save(ctx, t.tx, t.org, d, x); err != nil {
		return err
	}
	if err := t.exec(ctx, "noting why a device is read", `UPDATE infrastructure_devices SET by_network = true WHERE org_id = $1 AND infrastructure_device_id = $2`, d.id); err != nil {
		return err
	}
	if err := t.proven(ctx, d.id, a); err != nil {
		return err
	}
	if err := t.made(ctx, d.id, a); err != nil {
		return err
	}
	// What was looked for at this address isn't there, then: a stack, say, of which only a small part has stayed. Without that, nobody
	// would know that it can have moved.
	rows, _ := t.tx.Query(ctx, `UPDATE infrastructure_devices SET other_at = $5 WHERE org_id = $1 AND infrastructure_device_id <> $2 AND address_space_id = $3 AND address = $4 AND by_network AND displaced_at IS NOT NULL AND other_at IS NULL AND out_of_service_at IS NULL
		RETURNING infrastructure_device_id, name`, t.org, d.id, a.space, a.At, a.last)
	type left struct{ ID, Name string }
	gone, err := pgx.CollectRows(rows, pgx.RowToStructByPos[left])
	if err != nil {
		return fmt.Errorf("noting that something else is at an address: %w", err)
	}
	for _, k := range gone {
		if err := t.logged(ctx, logged{"switch.displaced", k.ID, k.Name, map[string]any{"address": a.At.String()}}); err != nil {
			return err
		}
	}
	if err := t.tookTurn(ctx, d.id, a); err != nil {
		return err
	}
	if err := t.logged(ctx, logged{"switch.read_by_itself", d.id, d.name, map[string]any{"address": a.At.String()}}); err != nil {
		return err
	}
	if len(a.Own) > 0 && !slices.Contains(a.Own, a.At) {
		t.ask(gearQuestion{cause: causeAddress, network: a.network, address: a.At.String(), name: d.name, about: d.id,
			why: "it's read there, and doesn't say itself that it has this address. Maybe it's behind something that passes questions on", help: "check on the device whether that's one of its addresses"})
	}
	t.log.InfoContext(ctx, "gear in a management network is read from now on", "infrastructure_device", d.id, "management_network", a.network, "eye", a.eye)
	return t.finish(ctx, a.id, a.eye, "done", "", d.id)
}

// made notes what a device is made of. The first reading that gets into its history is compared with this. If it has said
// nothing about that, there's still its engine: as long as that goes on without a break, it's the same.
func (t *tender) made(ctx context.Context, id string, a answeredTry) error {
	return t.exec(ctx, "noting what a device is made of", `INSERT INTO infrastructure_hardware (org_id, infrastructure_device_id, first_at, last_at, serial_numbers, port_macs, engine_id, engine_boots, engine_started_at, identity_at)
		SELECT $1, $2, $3, $3, $4, $5::text[]::macaddr[], $6, $7, $8, $9 WHERE NOT EXISTS (SELECT 1 FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2)`,
		id, a.first, append([]string{}, a.Serials...), portTexts(a.Ports), a.engine, int64(a.Boots), a.Started, a.last)
}

// proven notes whom the login of a device is for: the engine that has signed at its first look.
func (t *tender) proven(ctx context.Context, id string, a answeredTry) error {
	return t.exec(ctx, "noting whom a login is for", `UPDATE infrastructure_snmp SET engine_id = $3 WHERE org_id = $1 AND infrastructure_device_id = $2`, id, a.engine)
}

// randomPart is the end of an ID, which is made up. It begins with the time, which is the same for all that are made at once.
func randomPart(id string) string {
	if len(id) > 6 {
		return id[len(id)-6:]
	}
	return id
}

// freeName is what a new device is called: as it calls itself, if nothing else is called that.
func (t *tender) freeName(ctx context.Context, a answeredTry) (string, error) {
	return freeGearNameExcluding(ctx, t.tx, t.org, "", a.name, a.At.String())
}

// move has a known device read where it is now, with its history.
func (t *tender) move(ctx context.Context, a answeredTry, k *knownGear) error {
	x, err := t.useTried(ctx, a)
	if err != nil {
		return err
	}
	sealed, err := t.access.SealCredentials(x.credentials, t.org, k.ID)
	if err != nil {
		return t.noKey(err)
	}
	if k.retired != nil {
		if err := t.returning(ctx, k.ID, a.At.String(), a.site); err != nil {
			return err
		}
	}
	if k.eye != "" {
		t.eyes[k.eye] = true
	}
	// If it has another engine, it can say something else of its entries than before, such as "reachable" of all of them.
	if err := t.exec(ctx, "forgetting whether a router says whom it reaches", `DELETE FROM router_states WHERE org_id = $1 AND infrastructure_device_id = $2 AND $3 IS DISTINCT FROM
		(SELECT h.engine_id FROM infrastructure_hardware h WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 ORDER BY h.first_at DESC LIMIT 1)`, k.ID, a.engine); err != nil {
		return err
	}
	// What its eye has read until now was at another address. Versions count up for each eye, and what another one has read isn't
	// taken any more.
	if err := t.exec(ctx, "forgetting whom a login was for", `UPDATE infrastructure_snmp s SET engine_after = greatest(0, (SELECT max(c.version) FROM eye_configs c WHERE c.org_id = $1 AND c.eye_id = $3),
			(SELECT b.applied_config_version FROM eye_heartbeats b WHERE b.org_id = $1 AND b.eye_id = $3))
		WHERE s.org_id = $1 AND s.infrastructure_device_id = $2`, k.ID, a.eye); err != nil {
		return err
	}
	if err := t.exec(ctx, "noting where a device has moved", `UPDATE infrastructure_devices SET address = $3, address_space_id = $4, poller_eye_id = $5, displaced_at = NULL, other_at = NULL, split_into = NULL WHERE org_id = $1 AND infrastructure_device_id = $2`,
		k.ID, a.At, a.space, a.eye); err != nil {
		return err
	}
	if err := t.exec(ctx, "noting how a device is read", `UPDATE infrastructure_snmp SET port = $3, credentials = $4, login_copy = $4, login_id = $5, version = $6, username = $7, auth_protocol = $8, priv_protocol = $9,
		login_change_id = NULL, login_changed_at = NULL, old_credentials = NULL, old_version = NULL, old_priv_protocol = NULL, next_withheld = NULL, login_outdated = false, -- this one has just worked
		engine_id = $10, contest_held_at = NULL, approved_macs = CASE WHEN $11 THEN approved_macs ELSE '{}' END, own_macs = CASE WHEN $11 THEN own_macs ELSE '{}' END
		WHERE org_id = $1 AND infrastructure_device_id = $2`, k.ID, mayuse.Port, sealed, a.login, x.version, x.username, x.auth, x.priv, a.engine, k.At == a.At && k.Space == a.Space); err != nil {
		return err
	}
	if err := t.made(ctx, k.ID, a); err != nil {
		return err
	}
	if err := t.exec(ctx, "noting which engine a device has", `UPDATE infrastructure_hardware h SET engine_id = $3, engine_boots = $4, engine_started_at = $5, identity_at = $8, unclear_since = NULL, part_since = NULL, part_serials = '{}', part_ports = '{}',
			serial_numbers = CASE WHEN cardinality($6::text[]) > 0 THEN $6 ELSE h.serial_numbers END, port_macs = CASE WHEN cardinality($7::text[]) > 0 THEN $7::text[]::macaddr[] ELSE h.port_macs END
		WHERE h.org_id = $1 AND h.infrastructure_device_id = $2 AND h.first_at = (SELECT max(first_at) FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = $2)`, k.ID, a.engine, int64(a.Boots), a.Started, append([]string{}, a.Serials...), portTexts(a.Ports), a.last); err != nil {
		return err
	}
	if err := t.tookTurn(ctx, k.ID, a); err != nil {
		return err
	}
	if k.At != a.At || k.Space != a.Space {
		if err := movedFrom(ctx, t.tx, t.org, k.ID, k.Space, k.At); err != nil {
			return err
		}
		// Whatever comes to its old address, and what were other addresses of it, is something to look at again.
		if err := t.exec(ctx, "forgetting where a device was", `DELETE FROM gear_tries WHERE org_id = $1 AND looks_like = $2 AND state IN ('done', 'joined')`, k.ID); err != nil {
			return err
		}
		if k.retired != nil {
			return t.finish(ctx, a.id, a.eye, "done", "", k.ID)
		}
		t.ask(gearQuestion{cause: causeMoved, network: a.network, address: a.At.String(), name: k.name, about: k.ID + " " + t.at.Format(time.RFC3339),
			why: "it was read at " + k.At.String() + " until now, and nothing of it answers there any more", help: "if nobody has moved it, look at what's at both addresses"})
		details := map[string]any{"address": []string{k.At.String(), a.At.String()}}
		if err := t.logged(ctx, logged{"switch.moved_by_itself", k.ID, k.name, details}); err != nil {
			return err
		}
	}
	t.log.InfoContext(ctx, "a switch is read here from now on", "infrastructure_device", k.ID, "moved", k.At != a.At, "eye", a.eye)
	return t.finish(ctx, a.id, a.eye, "done", "", k.ID)
}

// aboutNewGear is an SQL condition for the row r of gear_tries: something has refused a login, and that says something about others. What's to be handed
// over has another login that works, and so has one that was read elsewhere, and whose login is being changed.
// One host can make up MAC addresses, and engine IDs too, so whoever isn't there any more doesn't count.
const aboutNewGear = `r.org_id = $1 AND r.state = 'refused' AND r.hand_over IS NULL
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices c JOIN infrastructure_snmp cs USING (org_id, infrastructure_device_id)
				LEFT JOIN bindings cb ON cb.org_id = c.org_id AND cb.device_id = c.device_id AND cb.closed_at IS NULL AND cb.address_space_id = r.address_space_id AND cb.ip = r.ip
				WHERE c.org_id = $1 AND cs.login_change_id IS NOT NULL AND cs.login_id = r.login_id AND (c.infrastructure_device_id = r.trace_of OR cs.engine_id = r.engine_id OR cb.ip IS NOT NULL))
			AND (r.mac IS NULL AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = r.address_space_id AND b.ip = r.ip AND b.closed_at IS NULL)
				OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = r.address_space_id AND b.ip = r.ip AND b.closed_at IS NULL AND (r.mac IS NULL OR b.mac = r.mac)))`

// pause stops trying a login on new gear if too many have turned it down. Somebody has probably entered the wrong one, or
// has none on their gear yet. What's read already isn't touched.
func (t *tender) pause(ctx context.Context) error {
	// Nobody counts twice who has the same address, or the same MAC address.
	const devices = `least(count(DISTINCT coalesce(r.mac::text, host(r.ip))), count(DISTINCT r.ip))`
	rows, _ := t.tx.Query(ctx, `SELECT r.management_network_id, r.login_id, `+devices+`, coalesce(max(p.times), 0),
			-- Once it has worked again, the next pause is a short one.
			coalesce(bool_or(EXISTS (SELECT 1 FROM gear_tries o WHERE o.org_id = $1 AND o.management_network_id = r.management_network_id AND o.login_id = r.login_id AND o.answered_at > p.since)), false),
			max(l.name), array_agg(DISTINCT host(r.ip))
		FROM gear_tries r JOIN snmp_logins l ON l.org_id = r.org_id AND l.login_id = r.login_id AND l.entered_at = r.login_entered_at -- others say nothing about these
			LEFT JOIN gear_pauses p ON p.org_id = r.org_id AND p.management_network_id = r.management_network_id AND p.login_id = r.login_id AND p.since <= $5
		-- What's from a time when the server's clock was ahead doesn't count, or it would pause the login again and again until then.
		WHERE `+aboutNewGear+` AND r.ended_at > $2 AND r.ended_at <= $5 AND r.ended_at > coalesce(p.until, 'epoch') AND coalesce(p.until, 'epoch') <= $3
			-- Whoever has turned these credentials down before says nothing new.
			AND NOT EXISTS (SELECT 1 FROM gear_tries e WHERE e.org_id = $1 AND e.management_network_id = r.management_network_id AND e.login_id = r.login_id AND e.login_entered_at = r.login_entered_at
				AND e.state = 'refused' AND e.made_at < r.made_at AND (e.ip = r.ip OR e.mac = r.mac))
		GROUP BY r.management_network_id, r.login_id HAVING `+devices+` >= $4`, t.org, t.at.Add(-refusedWithin), t.at, refusedByMany, t.at.Add(farAhead))
	type many struct {
		Network, Login string
		By, Times      int
		Worked         bool
		Name           string
		Addresses      []string
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[many])
	if err != nil {
		return fmt.Errorf("looking for logins that too many have turned down: %w", err)
	}
	for _, m := range all {
		if m.Worked {
			m.Times = 0
		}
		m.Times++
		until := t.at.Add(pauses[min(m.Times, len(pauses))-1])
		if err := t.exec(ctx, "pausing a login", `INSERT INTO gear_pauses (org_id, management_network_id, login_id, since, until, times, refused_by) VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id, management_network_id, login_id) DO UPDATE SET since = EXCLUDED.since, until = EXCLUDED.until, times = EXCLUDED.times, refused_by = EXCLUDED.refused_by`,
			m.Network, m.Login, t.at, until, m.Times, m.By); err != nil {
			return err
		}
		t.ask(gearQuestion{cause: causePaused, network: m.Network, about: m.Login + " " + t.at.Format(time.RFC3339),
			addresses: m.Addresses,
			why:       fmt.Sprintf("%d devices have refused the login %s within an hour, so nothing new gets it for now", m.By, m.Name),
			help:      "check the user name and the passphrases"})
	}
	return nil
}

// start begins the tries that are due, in each network where somebody has pressed.
func (t *tender) start(ctx context.Context) error {
	networks, err := listManagementNetworks(ctx, t.tx, t.org, "")
	if err != nil {
		return err
	}
	for _, m := range networks {
		if m.GetLeftAloneAt() != nil || m.GetReadsByItselfSince() == nil {
			continue // nobody has pressed yet, or a login can go somewhere that nobody has seen
		}
		if worked, err := t.worked(ctx, "starting tries in a network", m.GetManagementNetworkId(), func(ctx context.Context) error { _, err := t.startIn(ctx, m); return err }); err != nil {
			return err
		} else if !worked {
			t.round.running = nil // those that it has counted haven't begun
		}
	}
	return nil
}

// startIn begins them in one network, and returns the list as it was before.
func (t *tender) startIn(ctx context.Context, m *apiv1.ManagementNetwork) (started int, err error) {
	if m.GetLeftAloneAt() != nil {
		return 0, errNetworkChanged
	}
	n, err := t.loadGearNetwork(ctx, t.tx, t.org, m, t.round)
	if err != nil {
		return 0, err
	}
	list, err := t.gearIn(ctx, t.tx, t.org, n)
	if err != nil {
		return 0, err
	}
	id := m.GetManagementNetworkId()
	if list, err = t.withoutVisitors(ctx, n, list); err != nil {
		return 0, err
	}
	// In the hour after a restore, a press is only about what it's about. The rounds leave everything else out by themselves then.
	if after, err := t.restoredLately(ctx); err != nil {
		return 0, err
	} else if after {
		list = slices.DeleteFunc(list, func(f *find) bool { return !f.pressed })
	}
	// Nothing that's asked again because of this is asked in this round, so the list still holds.
	if err := t.alone(ctx, "looking again at what wasn't clear", id, func(ctx context.Context) error { return t.settle(ctx, n, list) }); err != nil {
		return 0, err
	}
	// Those that somebody has pressed for come first, then those that are sure. What hasn't taken a login before waits for all others.
	slices.SortStableFunc(list, func(a, b *find) int {
		rank := func(f *find) int {
			switch {
			case f.pressed:
				return 0
			case n.triedInVain(f):
				return 4
			case f.trace != nil || f.home:
				return 1
			case f.strong:
				return 2
			}
			return 3
		}
		return cmp.Compare(rank(a), rank(b))
	})
	for _, f := range list {
		if f.login == "" || !n.allows(f.target.eye, f.login) || n.running.all >= triesAtOnce || n.running.in[id] >= triesInNetwork {
			continue
		}
		// Of two with one engine ID, one waits: they can be one device, or a copy of its configuration.
		if is, ok := n.running.engines[string(f.target.engine)]; ok && is.ip != f.target.ip && t.at.Sub(is.made) < oneAtATime {
			continue
		}
		// And a host that shows the MAC address of a device at many addresses doesn't take the places of all others.
		of := ""
		if f.trace != nil {
			of = f.trace.id
		}
		over := ""
		var overAt *time.Time
		if f.handOver {
			over, overAt = f.GetRecord().GetId(), &f.byHand.pressed
		}
		if at, is := n.running.traces[of]; is && t.at.Sub(at) < oneAtATime {
			continue
		}
		// What's being looked at there is something else, by its MAC address. There's one try at a time at an address.
		rows, _ := t.tx.Query(ctx, `UPDATE gear_tries SET state = CASE WHEN answered_at IS NULL THEN 'other' ELSE 'unclear' END, ended_at = $4, put_away = true
			WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND state = 'trying' RETURNING eye_id`, t.org, n.space, f.target.ip, t.at)
		before, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return started, fmt.Errorf("ending a try: %w", err)
		}
		for _, eye := range before {
			t.eyes[eye] = true
		}
		i := slices.IndexFunc(n.logins, func(l gearLogin) bool { return l.id == f.login })
		if err := t.exec(ctx, "trying a login on gear", `INSERT INTO gear_tries (org_id, try_id, management_network_id, address_space_id, ip, mac, eye_id, login_id, login_entered_at, engine_id, pressed, as_new, trace_of, hand_over, hand_over_at, state, made_at)
			VALUES ($1, $2, $3, $4, $5, nullif($6, '')::macaddr, $7, $8, $9, $10, $11, $12, nullif($13, ''), nullif($14, ''), $15, 'trying', $16)`,
			db.NewID(), m.GetManagementNetworkId(), n.space, f.target.ip, f.mac, f.target.eye, f.login, n.logins[i].entered, f.target.engine, f.pressed, n.choice(f).asNew && f.wanted, of, over, overAt, t.at); err != nil {
			return started, err
		}
		n.running.engines[string(f.target.engine)] = engineTry{f.target.ip, t.at}
		n.running.count(id, of, t.at)
		t.eyes[f.target.eye] = true
		started++
	}
	return started, t.questionsIn(ctx, n, list)
}

// forget drops what was tried long ago where nobody answers any more. If the clock jumps ahead, that isn't long ago: logins would go
// once more to whoever has turned them down.
func (t *tender) forget(ctx context.Context) error {
	trusted, err := t.cfg.trusted(ctx, t.tx, t.at)
	if err != nil {
		return err
	}
	return t.exec(ctx, "forgetting old tries", `DELETE FROM gear_tries x WHERE org_id = $1 AND (ended_at < $2
			AND NOT EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = x.address_space_id AND a.ip = x.ip AND a.answered_at > $3)
		-- What goes on refusing it is asked once a week. Of all that, the last ones say enough.
		OR ended_at < $4 AND state IN ('refused', 'silent', 'other') AND (SELECT count(*) FROM (SELECT 1 FROM gear_tries n WHERE n.org_id = $1 AND n.management_network_id = x.management_network_id AND n.ip = x.ip
			AND n.login_id = x.login_id AND n.login_entered_at = x.login_entered_at AND n.mac IS NOT DISTINCT FROM x.mac AND n.state = x.state AND n.made_at > x.made_at LIMIT $5) l) >= $5)`, trusted.Add(-triesKept), trusted.Add(-answersCount), trusted.Add(-refusalsKept), maxSilent+1)
}
