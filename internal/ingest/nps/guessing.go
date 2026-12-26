package nps

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/refusals"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const (
	// slot is how long names are counted together, and slots how many of these are looked at: an hour.
	slot  = 10 * time.Minute
	slots = 6
	// guessedNames is how many different names on one device within an hour nobody tries by accident, and guessedDevices on how many devices
	// one person's name can be refused who has never been let in there.
	//
	// A laptop at its login screen has none. A phone with an old password has one, all night, and so has each device of a class whose
	// passwords were changed. Somebody who mistypes their name in four ways has four, and a few people do that at one PC in a lesson. A
	// class's tablets with one account that they share have all been let in before.
	guessedNames, guessedDevices = 10, 10
	// mostNumbers is how many are kept of ten minutes. More say nothing new.
	mostNumbers = 64
	// toldAgain is when people hear again of somebody who goes on.
	toldAgain = 24 * time.Hour
)

// about is what guesses are counted for: the names on a device, or the devices of a person's name.
type about struct{ kind, id string }

const aDevice, aPerson = "device", "person"

// tried has the numbers of each ten minutes.
type tried map[time.Time]map[int32]bool

func (t tried) add(at time.Time, number int32) {
	at = at.UTC().Truncate(slot)
	if t[at] == nil {
		t[at] = map[int32]bool{}
	}
	t[at][number] = true
}

// most is how many different ones there were within an hour, whenever that was.
func (t tried) most() (most int) {
	for from := range t {
		hour := map[int32]bool{}
		for at, numbers := range t {
			if !at.Before(from) && at.Before(from.Add(slots*slot)) {
				maps.Copy(hour, numbers)
			}
		}
		most = max(most, len(hour))
	}
	return most
}

// tellOfGuessing tells people, once a day for each, of a device where somebody tries many names, and of a person whose name is tried on many devices.
func (w *writer) tellOfGuessing(ctx context.Context, list []refusal, holders map[string]holder) error {
	list = slices.DeleteFunc(slices.Clone(list), func(f refusal) bool { return f.tried == 0 })
	if len(list) == 0 {
		return nil
	}
	elsewhere, err := w.neverLetIn(ctx, list)
	if err != nil {
		return err
	}
	counted, last := map[about]tried{}, map[about]refusal{} // the newest of each
	count := func(a about, f refusal, number int32) {
		if counted[a] == nil {
			counted[a] = tried{}
		}
		counted[a].add(f.at, number)
		if !f.at.Before(last[a].at) {
			last[a] = f
		}
	}
	from, until := list[0].at, list[0].at
	for _, f := range list {
		if f.at.Before(from) {
			from = f.at
		}
		if f.at.After(until) {
			until = f.at
		}
		count(about{aDevice, f.mac}, f, f.tried)
		if elsewhere[[2]string{f.mac, f.key}] {
			count(about{aPerson, f.key}, f, deviceNumber(f.mac))
		}
	}
	// Two servers can write about one device. The rows are taken in one order, and what's read after that is what both have.
	order := slices.SortedFunc(maps.Keys(counted), func(a, b about) int { return cmp.Or(cmp.Compare(a.kind, b.kind), cmp.Compare(a.id, b.id)) })
	batch := &pgx.Batch{}
	var kinds, ids []string
	for _, a := range order {
		kinds, ids = append(kinds, a.kind), append(ids, a.id)
		for _, at := range slices.SortedFunc(maps.Keys(counted[a]), time.Time.Compare) {
			numbers := slices.Sorted(maps.Keys(counted[a][at]))
			batch.Queue(`INSERT INTO signin_tries AS t (org_id, kind, about, since, numbers) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org_id, kind, about, since) DO UPDATE SET
				numbers = ARRAY(SELECT DISTINCT n FROM unnest(t.numbers || excluded.numbers) n ORDER BY n LIMIT $6)`, w.org, a.kind, a.id, at, numbers[:min(len(numbers), mostNumbers)], mostNumbers)
		}
	}
	if err := w.SendBatch(ctx, batch).Close(); err != nil {
		return fmt.Errorf("nps: counting what was tried: %w", err)
	}
	// Records of two servers don't come in order, so the hour after counts as well as the one before.
	rows, _ := w.Query(ctx, `SELECT t.kind, t.about, t.since, t.numbers FROM signin_tries t JOIN unnest($2::text[], $3::text[]) x (kind, about) USING (kind, about)
		WHERE t.org_id = $1 AND t.since > $4 AND t.since < $5`, w.org, kinds, ids, from.UTC().Truncate(slot).Add(-slots*slot), until.UTC().Truncate(slot).Add(slots*slot))
	var a about
	var at time.Time
	var numbers []int32
	if _, err := pgx.ForEachRow(rows, []any{&a.kind, &a.id, &at, &numbers}, func() error {
		for _, number := range numbers {
			counted[a].add(at, number)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("nps: reading what was tried: %w", err)
	}
	for _, a := range order {
		most := counted[a].most()
		detail := &eventsv1.SigninGuessing{}
		device := ""
		switch {
		case a.kind == aDevice && most >= guessedNames:
			mac, _ := net.ParseMAC(a.id)                 // Postgres has written it
			detail.Mac, detail.Names = mac, uint32(most) //nolint:gosec // it's small
			device = holders[a.id].one()
		case a.kind == aPerson && most >= guessedDevices:
			detail.AccountId, detail.Account, detail.Devices = a.id, last[a].account, uint32(most) //nolint:gosec // it's small
		default:
			continue
		}
		if err := w.tellGuess(ctx, a, last[a], device, detail); err != nil {
			return err
		}
	}
	return nil
}

// neverLetIn returns those of the devices and people that say something: a person's name was refused on a device where they've never been let in. An
// account that isn't a person's, as an administrator has said, is on many devices anyway.
func (w *writer) neverLetIn(ctx context.Context, list []refusal) (map[[2]string]bool, error) {
	var macs, keys []string
	for _, f := range list {
		if f.kind == refusals.Person {
			macs, keys = append(macs, f.mac), append(keys, f.key)
		}
	}
	never := map[[2]string]bool{}
	if len(macs) == 0 {
		return never, nil
	}
	rows, _ := w.Query(ctx, `SELECT DISTINCT x.mac::text, x.key FROM unnest($2::text[]::macaddr[], $3::text[]) x (mac, key)
		WHERE NOT EXISTS (SELECT 1 FROM signin_let_in l WHERE l.org_id = $1 AND l.identity_key = x.key AND l.mac = x.mac)
			AND NOT EXISTS (SELECT 1 FROM signin_seen s WHERE s.org_id = $1 AND s.mac = x.mac AND s.kind = 'person' AND s.identity_key = x.key)
			AND NOT EXISTS (SELECT 1 FROM signin_accounts a WHERE a.org_id = $1 AND a.identity_key = x.key AND NOT a.person)`, w.org, macs, keys)
	var mac, key string
	if _, err := pgx.ForEachRow(rows, []any{&mac, &key}, func() error { never[[2]string{mac, key}] = true; return nil }); err != nil {
		return nil, fmt.Errorf("nps: looking where people were let in: %w", err)
	}
	return never, nil
}

// tellGuess sends the event, unless people have heard of it within a day.
func (w *writer) tellGuess(ctx context.Context, a about, last refusal, device string, detail *eventsv1.SigninGuessing) error {
	tag, err := w.Exec(ctx, `INSERT INTO signin_guesses AS g VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, kind, about) DO UPDATE SET told_at = excluded.told_at WHERE g.told_at <= $5`,
		w.org, a.kind, a.id, w.now, w.now.Add(-toldAgain))
	if err != nil {
		return fmt.Errorf("nps: noting that somebody guesses: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	detail.Nas, detail.NasAddress, detail.Wifi = last.nas, last.address, last.wifi
	ev := &eventsv1.Event{EventId: db.NewID(), OrgId: w.org, OccurredAt: timestamppb.New(last.at), Detail: &eventsv1.Event_SigninGuessing{SigninGuessing: detail}}
	if device != "" {
		ev.DeviceId = &device
	}
	raw, err := proto.Marshal(ev)
	if err != nil {
		return fmt.Errorf("nps: %w", err)
	}
	if _, err := w.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ($1, $2, $3, $4, $5, $6)`, w.org, ev.GetEventId(), last.at, wire.EventType(ev), ev.DeviceId, raw); err != nil {
		return fmt.Errorf("nps: logging that somebody guesses: %w", err)
	}
	var out outbox.Batch
	out.Event(ev)
	return out.Write(ctx, w.Tx)
}
