package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
)

// What people are told about gear in a management network, once for each device and cause.
const (
	// causeWaits is for gear that something says for sure is such, and that isn't read before somebody has pressed.
	causeWaits = "waits"
	// causeRefused is for gear that has turned down all logins, or doesn't answer once it gets one. A host that only acts
	// like a switch does that too.
	causeRefused = "refused"
	// causeUnclear is for what may be a device that's known, causeAddress for one that doesn't say that it has the address
	// that it answers at, and causeMerged for two that somebody has made one.
	causeUnclear, causeAddress, causeMerged = "unclear", "address", "merged"
	// causeClaimed is for gear that goes on being read while somebody else says they have its address.
	causeClaimed = "claimed"
	// causeMoved is for gear that's read at another address from now on. It isn't a question if somebody has moved it.
	causeMoved = "moved"
	// causeDisplaced is for gear at whose address other hardware has answered for a while, and that hasn't turned up.
	// causeChanged is for a network that somebody has changed so that a login can go somewhere new. Until somebody presses
	// again, nothing new is read there.
	causeDisplaced, causeChanged = "displaced", "changed"
	// causePaused is for a login that isn't tried on anything new for now.
	causePaused = "paused"
)

// maxNamed is how many devices one message names.
const maxNamed = 10

// gearQuestion is something that a person has to look at.
type gearQuestion struct {
	cause, network, address, name string
	// about is what it's remembered by: people are told once.
	about, why, help string
	// addresses are those that it's about, if there are several.
	addresses []string
}

func (t *tender) ask(q gearQuestion) { t.asked = append(t.asked, q) }

// questionsIn asks about what doesn't go on by itself in a network. What isn't so any more is forgotten, so that people
// hear of it if it's so again.
func (t *tender) questionsIn(ctx context.Context, n *gearNetwork, list []*find) error {
	still := map[string][]string{causeWaits: {}, causeRefused: {}}
	for _, f := range list {
		if f.GetBothAnswer() {
			t.ask(gearQuestion{cause: causeMerged, network: n.GetManagementNetworkId(), address: f.GetIpAddresses()[0], name: f.GetName(), about: f.GetLooksLike().GetId(), why: f.GetWhy(), help: f.GetHelp()})
		}
		if !f.goneSince.IsZero() && slices.ContainsFunc(n.triesOf(f), func(t triedAt) bool { return t.state == "refused" && t.made.After(f.goneSince) }) {
			still[causeRefused] = append(still[causeRefused], f.about()) // it's tried again each day, and people have heard of it
		}
		if n.keepsSilent(f) {
			still[causeRefused] = append(still[causeRefused], f.about())
			t.ask(gearQuestion{cause: causeRefused, network: n.GetManagementNetworkId(), address: f.GetIpAddresses()[0], name: f.GetName(), about: f.about(),
				why: "it's there again after it was out of service, and doesn't answer to the network's login", help: "check the login on the device"})
			continue
		}
		cause := ""
		switch f.GetState() {
		case apiv1.GearState_GEAR_STATE_WAITS:
			cause = causeWaits
		case apiv1.GearState_GEAR_STATE_REFUSED:
			cause = causeRefused
		case apiv1.GearState_GEAR_STATE_UNREACHABLE:
			if n.knownOnly(f) {
				break // there's nothing to do about it
			}
			if cause = causeWaits; f.GetTriedAt() != nil {
				cause = causeRefused
			}
		}
		if f.GetState() != apiv1.GearState_GEAR_STATE_READ && n.triedInVain(f) {
			still[causeRefused] = append(still[causeRefused], f.about()) // people know that already, and only hear of it again once it has worked
		}
		inVain := f.GetState() == apiv1.GearState_GEAR_STATE_REFUSED || f.GetGaveUp()
		// Something weak is only worth a message if it answers over SNMPv3: then a tick is all that's missing. Neither is what's
		// tried again by itself, or what only waits for the first question.
		if cause == "" || !f.strong && !f.wanted && (len(f.answers) == 0 || cause != causeWaits || f.GetTriedAt() != nil) || f.login != "" || f.GetNextTryAt() != nil && !inVain || n.notAsked(f) || n.GetReadsByItselfSince() == nil {
			continue
		}
		if f.GetGroup() == apiv1.GearGroup_GEAR_GROUP_SURE && f.GetWhy() == "" {
			continue // it's only waiting for its turn
		}
		still[cause] = append(still[cause], f.about())
		t.ask(gearQuestion{cause: cause, network: n.GetManagementNetworkId(), address: f.GetIpAddresses()[0], name: f.GetName(), about: f.about(), why: f.GetWhy(), help: f.GetHelp()})
	}
	for cause, about := range still {
		if err := t.exec(ctx, "forgetting what's over", `DELETE FROM gear_told WHERE org_id = $1 AND management_network_id = $2 AND cause = $3 AND about <> ALL ($4)`, n.GetManagementNetworkId(), cause, about); err != nil {
			return err
		}
	}
	return nil
}

// askAboutClaims asks about gear that's read although somebody else says they have its address.
func (t *tender) askAboutClaims(ctx context.Context) error {
	facts, err := mayuse.Facts(ctx, t.tx, t.org, "")
	if err != nil {
		return err
	}
	claimed := []string{}
	for _, f := range facts {
		if !f.ByHand && f.Claimed() {
			claimed = append(claimed, f.ID)
		}
	}
	if err := t.exec(ctx, "forgetting what's over", `DELETE FROM gear_told WHERE org_id = $1 AND cause = $2 AND about <> ALL ($3)`, causeClaimed, claimed); err != nil || len(claimed) == 0 {
		return err
	}
	rows, _ := t.tx.Query(ctx, `SELECT d.infrastructure_device_id, d.name, host(d.address), m.management_network_id FROM infrastructure_devices d
		JOIN management_networks m ON m.org_id = d.org_id AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) ORDER BY d.address`, t.org, claimed)
	var id, name, address, network string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &address, &network}, func() error {
		t.ask(gearQuestion{cause: causeClaimed, network: network, address: address, name: name, about: id,
			why:  "something else says that it has the same address. It has proved itself, so it's still read, and nobody else gets the login",
			help: "find out what else has the address, and give one of the two another"})
		return nil
	}); err != nil {
		return fmt.Errorf("reading whose addresses are claimed: %w", err)
	}
	return nil
}

// saidAfter is how long something has to be so before people hear of it that mostly settles itself: after a power cut, gear
// turns up at other addresses within minutes, and whoever changes a network presses right away.
const saidAfter = time.Hour

// askAboutTheMissing asks about gear that's looked for, and about networks where nobody has pressed since they were changed.
func (t *tender) askAboutTheMissing(ctx context.Context) error {
	rows, _ := t.tx.Query(ctx, `SELECT m.management_network_id, host(d.address), d.name, d.infrastructure_device_id || ' ' || d.other_at FROM infrastructure_devices d
			JOIN management_networks m ON m.org_id = d.org_id AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address
		WHERE d.org_id = $1 AND d.other_at < $2 AND d.displaced_at IS NOT NULL AND d.split_into IS NULL AND d.out_of_service_at IS NULL ORDER BY d.address`, t.org, t.at.Add(-saidAfter))
	var network, address, name, about string
	if _, err := pgx.ForEachRow(rows, []any{&network, &address, &name, &about}, func() error {
		t.ask(gearQuestion{cause: causeDisplaced, network: network, address: address, name: name, about: about,
			why: "other hardware answers at its address, and it hasn't turned up anywhere else yet. As soon as it does, it goes on by itself", help: "if it was replaced, take it out of service. If it's switched off, there's nothing to do"})
		return nil
	}); err != nil {
		return fmt.Errorf("reading which gear is looked for: %w", err)
	}
	rows, _ = t.tx.Query(ctx, `SELECT m.management_network_id, m.widened_at::text FROM management_networks m WHERE m.org_id = $1 AND m.reads_since IS NULL AND m.left_alone_at IS NULL AND m.widened_at < $2
		AND (EXISTS (SELECT 1 FROM gear_choices c WHERE c.org_id = $1 AND c.management_network_id = m.management_network_id AND c.chosen_at <= m.widened_at AND c.wanted <> 'leave')
			OR EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = m.address_space_id AND d.address <<= m.cidr AND d.by_network AND d.out_of_service_at IS NULL)) ORDER BY 1`, t.org, t.at.Add(-saidAfter))
	if _, err := pgx.ForEachRow(rows, []any{&network, &about}, func() error {
		t.ask(gearQuestion{cause: causeChanged, network: network, about: about,
			why: "somebody has changed the network so that its login can go somewhere new. What was read goes on, and nothing new is read until somebody has seen the list", help: "look at the list of network gear, and have gear looked for there again"})
		return nil
	}); err != nil {
		return fmt.Errorf("reading which networks were changed: %w", err)
	}
	return nil
}

// tellPeople has them told about what's new, with one message for each network and cause.
func (t *tender) tellPeople(ctx context.Context) error {
	if err := t.askAboutClaims(ctx); err != nil {
		return err
	}
	if err := t.askAboutTheMissing(ctx); err != nil {
		return err
	}
	type place struct{ network, cause string }
	news := map[place][]gearQuestion{}
	var order []place
	for _, q := range t.asked {
		tag, err := t.tx.Exec(ctx, `INSERT INTO gear_told (org_id, management_network_id, cause, about, told_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, t.org, q.network, q.cause, q.about, t.at)
		if err != nil {
			return fmt.Errorf("noting what people were told: %w", err)
		}
		if tag.RowsAffected() == 0 {
			continue
		}
		p := place{q.network, q.cause}
		if news[p] == nil {
			order = append(order, p)
		}
		news[p] = append(news[p], q)
	}
	var events []*eventsv1.Event
	for _, p := range order {
		list := news[p]
		m, err := getManagementNetwork(ctx, t.tx, t.org, p.network)
		if err != nil {
			return err
		}
		ev := &eventsv1.GearQuestion{ManagementNetworkId: p.network, Network: m.GetSettings().GetCidr(), Cause: p.cause, Total: uint32(len(list)), Why: list[0].why, Help: list[0].help} //nolint:gosec // a /16 at most
		for _, q := range list[:min(len(list), maxNamed)] {
			for _, ip := range q.addresses[:min(len(q.addresses), maxNamed)] {
				ev.Gear = append(ev.Gear, &eventsv1.GearQuestion_Gear{Address: ip})
			}
			if len(q.addresses) > 0 {
				ev.Total = uint32(len(q.addresses)) //nolint:gosec // a /16 at most
			}
			if q.address != "" {
				ev.Gear = append(ev.Gear, &eventsv1.GearQuestion_Gear{Address: q.address, Name: cutTo(strings.TrimSpace(q.name), 100), Why: q.why})
			}
		}
		if slices.ContainsFunc(list, func(q gearQuestion) bool { return q.why != list[0].why || q.help != list[0].help }) {
			ev.Why, ev.Help = "", "look at the list of network gear" // each has its own
		}
		events = append(events, &eventsv1.Event{OrgId: t.org, OccurredAt: timestamppb.New(t.at), Detail: &eventsv1.Event_GearQuestion{GearQuestion: ev}})
	}
	t.asked = nil
	return server.Tell(ctx, t.tx, events)
}
