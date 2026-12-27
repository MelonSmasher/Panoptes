// Package outbox writes messages in the same transaction as the state change behind them.
// The relay publishes them to JetStream afterwards.
//
// A caller collects messages in a Batch while it works out what changed, and writes them
// before it commits:
//
//	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
//		var out outbox.Batch
//		// ... update the device's row, then:
//		out.Event(&eventsv1.Event{...})
//		out.IndexDevice(orgID, deviceID)
//		return out.Write(ctx, tx)
//	})
//
// Delivery is at least once, and across subjects in no particular order. Package wire says
// what the messages look like on the bus, and reads them.
package outbox

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"regexp"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Shards is how many parts the outbox is split into. It's the most relays that can work at
// the same time. A row's shard is fixed when it's written, so if this ever shrinks, the
// relay has to keep working through the higher shards until they're empty.
const Shards = 16

// MaxPayload is the largest message Write accepts. NATS takes 1 MiB by default, headers
// included, and a message it refuses would never leave the outbox.
const MaxPayload = 1<<20 - 4<<10

// Batch collects messages for one transaction. The zero value is ready to use. If the
// transaction is tried again, start a new Batch with it.
type Batch struct {
	rows    []row
	indexed map[string]bool // subjects of the index triggers in rows
	errs    []error
}

type row struct {
	id, orgID, subject string
	typ                string // the full protobuf name of the message in payload
	latestOnly         bool
	payload            []byte
}

// Event adds an event, published on evt.<org>.<object>.<what>. It fills in event_id if it's empty,
// so the caller can store the ID too.
func (b *Batch) Event(ev *eventsv1.Event) {
	typ := wire.EventType(ev)
	switch {
	case typ == "":
		b.fail("an event has no detail, so it has no type")
		return
	case ev.GetOccurredAt().CheckValid() != nil:
		b.fail("event %s has no valid occurred_at", typ)
		return
	case ev.DeviceId == nil && needsNoDevice(ev):
	case !validToken(ev.GetDeviceId()):
		b.fail("event %s has a bad device ID %q", typ, ev.GetDeviceId())
		return
	}
	if ev.GetEventId() == "" {
		ev.EventId = db.NewID()
	}
	b.add(ev.GetEventId(), ev.GetOrgId(), wire.EventSubject(ev.GetOrgId(), typ), false, ev)
}

// needsNoDevice reports whether an event is of a type that needn't be about a device.
func needsNoDevice(ev *eventsv1.Event) bool {
	switch ev.GetDetail().(type) {
	case *eventsv1.Event_DhcpRogueServer, *eventsv1.Event_GatewayNew, *eventsv1.Event_NotificationFailed, *eventsv1.Event_EyeOffline, *eventsv1.Event_EyeOnline,
		*eventsv1.Event_EyeUnapproved, *eventsv1.Event_EyeCopied, *eventsv1.Event_EyeElsewhere, *eventsv1.Event_EyeBack, *eventsv1.Event_EyeOverrun, *eventsv1.Event_EyeLastWatch, *eventsv1.Event_EyeDisagreement, *eventsv1.Event_BusFilling,
		*eventsv1.Event_BusSetAside, *eventsv1.Event_RuleMatched, *eventsv1.Event_RuleFailing, *eventsv1.Event_RuleWorksAgain, *eventsv1.Event_DiskFilling, *eventsv1.Event_DiskFreed,
		*eventsv1.Event_DeletionAnnounced, *eventsv1.Event_DeletionDone, *eventsv1.Event_SearchUnreliable, *eventsv1.Event_SearchReliable,
		*eventsv1.Event_BusSuspended, *eventsv1.Event_BusUnguarded, *eventsv1.Event_BusGuarded, *eventsv1.Event_WorkerUnguarded, *eventsv1.Event_WorkerGuarded,
		*eventsv1.Event_SwitchUnread, *eventsv1.Event_SwitchReadAgain, *eventsv1.Event_GearQuestion, // it may never have been read
		*eventsv1.Event_SigninGuessing,
		*eventsv1.Event_DhcpNetworkFull, *eventsv1.Event_DhcpNetworkFreed,
		*eventsv1.Event_SwitchPortErrors, *eventsv1.Event_SwitchPowerShort, *eventsv1.Event_SwitchPowerRefused,
		*eventsv1.Event_WorkerShutOut, *eventsv1.Event_RangeRoundsStopped:
		return true
	case *eventsv1.Event_DeviceIpConflict:
		// Virtual gateways can be at odds too, and those aren't devices.
		hosts := ev.GetDeviceIpConflict().GetHosts()
		return len(hosts) > 0 && !slices.ContainsFunc(hosts, func(h *eventsv1.DeviceIpConflict_Host) bool { return h.GetGateway() == nil })
	}
	return false
}

// EnrichJob adds an enrichment job for one device in one address space, published on
// enrich.<org>.<aspace>.<device>. Only one job per device waits there: a newer job replaces
// one that no worker has finished. The area that defines jobs has to register their type for
// wire.EnrichJobs first.
//
// Newer means inserted later. So that two transactions can't insert jobs for one device in
// the wrong order, update the device's row first: its lock makes them take turns.
func (b *Batch) EnrichJob(orgID, addressSpaceID, deviceID string, job proto.Message) {
	b.EnrichJobAt(orgID, addressSpaceID, "", deviceID, job)
}

// EnrichJobAt is EnrichJob for a job that only the workers of one site get. It's then published on enrich.<org>.<aspace>=<site>.<device>, and
// one that waits elsewhere for the same device isn't replaced.
func (b *Batch) EnrichJobAt(orgID, addressSpaceID, siteID, deviceID string, job proto.Message) {
	switch {
	case job == nil:
		b.fail("an enrichment job for device %q is nil", deviceID)
		return
	case !validToken(addressSpaceID) || !validToken(deviceID) || siteID != "" && !validToken(siteID):
		b.fail("an enrichment job has a bad address space or device ID: %q, %q", addressSpaceID, deviceID)
		return
	}
	b.add(db.NewID(), orgID, wire.EnrichSubject(orgID, wire.SiteLane(addressSpaceID, siteID), deviceID), true, job)
}

// IndexDevice adds an index trigger, published on idx.<org>.<device>. Add one whenever
// anything the search index shows about the device changes. Repeats in a batch cost
// nothing.
func (b *Batch) IndexDevice(orgID, deviceID string) {
	if !validToken(deviceID) {
		b.fail("an index trigger has a bad device ID %q", deviceID)
		return
	}
	subject := wire.IndexSubject(orgID, deviceID)
	if b.indexed[subject] {
		return
	}
	if b.indexed == nil {
		b.indexed = map[string]bool{}
	}
	b.indexed[subject] = true
	b.add(db.NewID(), orgID, subject, true, &eventsv1.IndexTrigger{OrgId: orgID, DeviceId: deviceID})
}

// Len returns the number of messages in the batch.
func (b *Batch) Len() int { return len(b.rows) }

// Write inserts the messages in the caller's transaction, in the order they were added. If
// any of them was bad it inserts nothing and says so, and the caller should roll back.
func (b *Batch) Write(ctx context.Context, tx pgx.Tx) error {
	if err := errors.Join(b.errs...); err != nil {
		return err
	}
	if len(b.rows) == 0 {
		return nil
	}
	n := len(b.rows)
	ids, orgs, subjects, types := make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	latest, shards := make([]bool, n), make([]int16, n)
	payloads := make(pgtype.FlatArray[[]byte], n) // a plain [][]byte could pass for a 2-D array
	for i, r := range b.rows {
		ids[i], orgs[i], subjects[i], types[i] = r.id, r.orgID, r.subject, r.typ
		latest[i], shards[i], payloads[i] = r.latestOnly, shard(r.subject), r.payload
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO outbox (id, org_id, subject, message_type, latest_only, shard, payload)
		SELECT id, org_id, subject, message_type, latest_only, shard, payload
		FROM unnest($1::text[], $2::text[], $3::text[], $4::text[], $5::boolean[], $6::smallint[], $7::bytea[])
			WITH ORDINALITY AS m (id, org_id, subject, message_type, latest_only, shard, payload, n)
		ORDER BY n`, ids, orgs, subjects, types, latest, shards, payloads)
	if err != nil {
		return fmt.Errorf("outbox: %w", err)
	}
	return nil
}

// add encodes a message and adds it, if it's the type that belongs on its subject.
func (b *Batch) add(id, orgID, subject string, latestOnly bool, msg proto.Message) {
	if !validToken(orgID) {
		b.fail("a message for %s has a bad organization ID", subject)
		return
	}
	typ, err := wire.Check(subject, msg)
	if err != nil {
		b.fail("%w", err)
		return
	}
	payload, err := proto.Marshal(msg)
	if err != nil {
		b.fail("encoding a message for %s: %w", subject, err)
		return
	}
	b.addEncoded(row{id: id, orgID: orgID, subject: subject, typ: typ, latestOnly: latestOnly, payload: payload})
}

func (b *Batch) addEncoded(r row) {
	if len(r.payload) > MaxPayload {
		b.fail("a message for %s is %d bytes, more than the %d NATS takes", r.subject, len(r.payload), MaxPayload)
		return
	}
	b.rows = append(b.rows, r)
}

func (b *Batch) fail(format string, args ...any) {
	b.errs = append(b.errs, fmt.Errorf("outbox: "+format, args...))
}

// An ID becomes one token of a subject, so a dot or a wildcard in one would send the
// message somewhere else.
var token = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func validToken(s string) bool { return token.MatchString(s) }

func shard(subject string) int16 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(subject))  // it never fails
	return int16(h.Sum32() % Shards) //nolint:gosec // below Shards
}
