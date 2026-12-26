package results

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A security system that has had enough of a worker often refuses its connections in the devices' names. Then every
// port looks closed, and believing that would empty the inventory. So when a worker suddenly finds ports closed
// on several devices, those closings wait for another look.
//
// Nobody knows of the first ones that they're the first of several. So people hear of each closing only once it's sure that it
// isn't: after sameTime. If more come by then, those come back, and nobody has heard of anything.

const (
	// manyDevices is on how many devices a worker has to find ports closed within sameTime for that.
	manyDevices = 3
	sameTime    = 10 * time.Minute
	// lookAgain is when the next look at such a device is, and lookOnceMore when the one after that is, if everything is
	// still refused. Many security systems shut somebody out for an hour, and each try can make that longer. So there are
	// no more than those two, and then it's looked at as usual.
	lookAgain    = 15 * time.Minute
	lookOnceMore = time.Hour
	// doubtFor is how long a closing can be in doubt at most. If a worker is shut out for longer, somebody
	// wants it that way, or the ports really are closed.
	// The usual looks are 22 to 26 hours apart, and the next one is to count.
	doubtFor = 20 * time.Hour
	// forgetDoubt is when a closing isn't in doubt any more if there hasn't been another look that could tell, such as
	// at a device that's switched off. Then nothing is known but that the port was open.
	forgetDoubt = 72 * time.Hour
)

// verdict is what becomes of a port that was open until now and has just been refused.
type verdict int

const (
	waits        verdict = iota // it goes on counting as open, for now
	closes                      // it's closed, and people hear of it
	closesUntold                // it's closed, and people hear of it later, if they do
)

// doubts decides about such a port.
//
// alive says that a TCP port of the device is open in the same look. Then the worker isn't shut out there, and at the
// second look, that settles it. allRefused says that every previously open TCP port of this device was refused with none
// answering open, so even on one device alone the closings wait at once, and however long that goes on, until one of them
// answers again: a worker can be shut out for days. After two weeks, they count as closed: see refusedSince. first says that it's the first look at the
// address, and nobody hears of its closings.
func (a *applier) doubts(ctx context.Context, ip netip.Addr, device identity.DeviceID, p place, at time.Time, alive, allRefused, first bool) (verdict, error) {
	fail := func(err error) (verdict, error) {
		return waits, fmt.Errorf("results: finding out whether a port has really closed: %w", err)
	}
	// After a stopped whole-block scan, closings on that device wait at least an hour before taking effect.
	minWait := lookAgain
	afterStoppedBlock := false
	var err error
	var lastStopped *time.Time
	var networkStopped bool
	if err := a.QueryRow(ctx, `SELECT max(last_stopped_at), EXISTS (SELECT 1 FROM block_stops s WHERE s.org_id = $1 AND s.address_space_id = $3 AND (s.worker_id IS NULL OR s.worker_id = $4)
				AND s.device_id IS NULL AND s.reason <> $7 AND (s.cidr IS NULL OR s.cidr >>= $5::inet) AND s.created_at <= $6 AND s.until_at > $6)
			FROM device_block_state WHERE org_id = $1 AND address_space_id = $3 AND `+partOf("device_id", "$2"),
		a.org, device, a.space, a.worker, ip, at, rangeStopReason).Scan(&lastStopped, &networkStopped); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(err)
	}
	if lastStopped != nil && at.Sub(*lastStopped) < blockCooldown {
		afterStoppedBlock = true
		minWait = max(minWait, blockCooldown)
	}

	// While the blocks of a network are stopped, and not because somebody has left it out, something may be wrong on the way there. Until a port of the device is open again, nothing closes.
	networkStopped = networkStopped && !alive

	var job string
	var since time.Time
	var held, told bool
	var refused *time.Time
	if allRefused && !a.block {
		if refused, err = a.refusedSince(ctx, ip, device, p, at); err != nil {
			return waits, err
		}
	}
	err = a.QueryRow(ctx, `SELECT job_id, first_at, held, told FROM doubted_closings
		WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 AND `+partOf("device_id", "$6"),
		a.org, a.space, ip, p.transport, p.port, device).Scan(&job, &since, &held, &told)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail(err)
	}
	if err == nil && held {
		// It goes by the time since it was first in doubt, whoever has looked in between and why.
		if job != a.job.GetJobId() && at.Sub(since) >= minWait && !afterStoppedBlock && (alive || !allRefused && !networkStopped && at.Sub(since) >= doubtFor || !networkStopped && refused != nil && at.Sub(*refused) >= refusedFor) {
			if _, err := a.settled(ctx, ip, p); err != nil {
				return waits, err
			}
			if told {
				return closesUntold, nil
			}
			return closes, nil
		}
		if _, err := a.Exec(ctx, `UPDATE doubted_closings SET at = $6, job_id = $7, refused_since = CASE WHEN $9 THEN refused_since ELSE $8::timestamptz END WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
			a.org, a.space, ip, p.transport, p.port, at, a.job.GetJobId(), refused, a.block && allRefused); err != nil {
			return fail(err)
		}
		return waits, nil
	}
	// Two results of a worker that are applied at the same time must not both count without the other.
	if _, err := a.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('doubted_closings ' || $1 || ' ' || $2, 0))`, string(a.org), a.worker); err != nil {
		return fail(err)
	}
	// It goes by when each was found closed for the first time. Those that are looked at again and again meanwhile are from
	// then, or else they'd cast doubt on whatever closes hours later.
	var others int
	if err := a.QueryRow(ctx, `SELECT count(DISTINCT device_id) FROM doubted_closings WHERE org_id = $1 AND worker_id = $2 AND first_at BETWEEN $3 AND $4 AND NOT `+partOf("device_id", "$5"),
		a.org, a.worker, at.Add(-sameTime), at.Add(sameTime), device).Scan(&others); err != nil {
		return fail(err)
	}
	several := others+1 >= manyDevices
	hold := several || allRefused || afterStoppedBlock || networkStopped
	if _, err := a.Exec(ctx, `
		INSERT INTO doubted_closings (org_id, address_space_id, ip, transport, port, device_id, worker_id, job_id, first_at, at, held, told, refused_since) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9, $10, $11, $12)
		ON CONFLICT (org_id, address_space_id, ip, transport, port) DO UPDATE SET device_id = EXCLUDED.device_id, worker_id = EXCLUDED.worker_id, job_id = EXCLUDED.job_id,
			first_at = EXCLUDED.first_at, at = EXCLUDED.at, held = EXCLUDED.held, back = false, told = EXCLUDED.told, refused_since = EXCLUDED.refused_since`,
		a.org, a.space, ip, p.transport, p.port, device, a.worker, a.job.GetJobId(), at, hold, first, refused); err != nil {
		return fail(err)
	}
	if several { // one device that's held says nothing about the others
		// Those before it are just as doubtful. bringBack sees to them, since this has no locks on their addresses.
		if _, err := a.Exec(ctx, `UPDATE doubted_closings SET back = true WHERE org_id = $1 AND worker_id = $2 AND NOT held AND first_at BETWEEN $3 AND $4`,
			a.org, a.worker, at.Add(-sameTime), at.Add(sameTime)); err != nil {
			return fail(err)
		}
	}
	switch {
	case hold:
		return waits, nil
	case first:
		return closes, nil
	}
	return closesUntold, nil
}

// refusedFor is how long everything has to be refused that was open on a device until its ports count as closed. By then, no security
// system shuts out a worker any more that has left the device alone. An eye has to have heard the device all the while, eyeEvery at the latest,
// and the usual scans have to have gone on, lookEvery at the latest: they're 22 to 26 hours apart. So with a device that's scanned less often,
// it takes a port that's open again.
const (
	refusedFor = 14 * 24 * time.Hour
	eyeEvery   = 24 * time.Hour
	lookEvery  = 36 * time.Hour
)

// refusedSince returns since when a port has been refused in every ordinary scan, along with everything else that was open, although nothing
// but these scans can have annoyed anybody. It's now if that has only begun, if there was a day without a scan, or if no eye has heard the device since yesterday.
func (a *applier) refusedSince(ctx context.Context, ip netip.Addr, device identity.DeviceID, p place, at time.Time) (*time.Time, error) {
	var since *time.Time
	err := a.QueryRow(ctx, `SELECT refused_since FROM doubted_closings c WHERE c.org_id = $1 AND c.address_space_id = $2 AND c.ip = $3 AND c.transport = $4 AND c.port = $5 AND c.held AND c.at >= $7::timestamptz - $9::interval
			AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = $2 AND b.ip = $3 AND b.closed_at IS NULL AND b.last_confirmed_alive >= $7::timestamptz - $8::interval)
			AND NOT EXISTS (SELECT 1 FROM device_block_state s WHERE s.org_id = $1 AND s.address_space_id = $2 AND `+partOf("s.device_id", "$6")+` AND s.last_block_at >= c.refused_since)`,
		a.org, a.space, ip, p.transport, p.port, device, at, eyeEvery, lookEvery).Scan(&since)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("results: looking since when a port is refused: %w", err)
	}
	if since == nil {
		since = &at
	}
	return since, nil
}

// untold sees to it that nobody hears of a closing, because its service has only moved to another port.
func (a *applier) untold(ctx context.Context, ip netip.Addr, p place) error {
	if _, err := a.Exec(ctx, `UPDATE doubted_closings SET told = true WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
		a.org, a.space, ip, p.transport, p.port); err != nil {
		return fmt.Errorf("results: keeping quiet about a port: %w", err)
	}
	return nil
}

// tellClosings has people hear of the ports that were closed by some time, and that turned out not to be the first of
// several.
func tellClosings(ctx context.Context, tx *inventory.Tx, org identity.OrgID, by time.Time) error {
	rows, _ := tx.Query(ctx, `
		WITH told AS (
			UPDATE doubted_closings SET told = true WHERE org_id = $1 AND NOT told AND NOT held AND NOT back AND at <= $2 RETURNING address_space_id, ip, transport, port, device_id, at)
		SELECT t.address_space_id, t.ip, t.transport, t.port, coalesce(a.new_device_id, t.device_id), t.at FROM told t
			LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = t.device_id ORDER BY t.at, t.address_space_id, t.ip, t.transport, t.port`, org, by)
	type toldClosing struct {
		space, device string
		ip            netip.Addr
		p             place
		at            time.Time
	}
	var closed []toldClosing
	var space, device string
	var ip netip.Addr
	var p place
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&space, &ip, &p.transport, &p.port, &device, &at}, func() error {
		closed = append(closed, toldClosing{space, device, ip, p, at})
		tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(at), DeviceId: &device, Detail: &eventsv1.Event_ServiceClosed{ServiceClosed: &eventsv1.ServiceClosed{
			AddressSpaceId: space, Ip: ip.Unmap().AsSlice(), Transport: eventTransports[p.transport], Port: p.port,
		}}})
		return nil
	}); err != nil {
		return fmt.Errorf("results: telling of ports that have closed: %w", err)
	}
	for _, c := range closed {
		if err := removeConfirmedClosedFromLast(ctx, tx, org, c.device, c.space, c.ip, c.p); err != nil {
			return err
		}
	}
	return nil
}

// settled notes that there's no doubt about a port any more. untold says that it was closed and nobody has heard of that
// yet. If it's open again, there's nothing to tell at all.
func (a *applier) settled(ctx context.Context, ip netip.Addr, p place) (untold bool, err error) {
	err = a.QueryRow(ctx, `DELETE FROM doubted_closings WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5 RETURNING NOT held AND NOT told`,
		a.org, a.space, ip, p.transport, p.port).Scan(&untold)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, fmt.Errorf("results: noting that a port isn't in doubt any more: %w", err)
	}
	return untold, nil
}

// lookSoon has a device looked at again soon if the job that has just ended left closings in doubt.
func (a *applier) lookSoon(ctx context.Context, at time.Time) error {
	if _, err := a.Exec(ctx, `UPDATE enrichment_schedule s SET due_at = least(s.due_at, $5::timestamptz + CASE WHEN d.since > $5::timestamptz - $6::interval THEN $6::interval ELSE $7::interval END)
		FROM (SELECT max(first_at) AS since FROM doubted_closings d WHERE org_id = $1 AND address_space_id = $3 AND job_id = $4 AND held AND NOT `+isBusy+`) d
		WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.job_id = $4 AND d.since > $5::timestamptz - $7::interval`,
		a.org, a.job.GetDeviceId(), a.space, a.job.GetJobId(), at, lookAgain, lookOnceMore); err != nil {
		return fmt.Errorf("results: having a device looked at again: %w", err)
	}
	return nil
}

// bringBack reopens the ports that a worker found closed right before it found more of them closed on other devices. The
// history keeps that they were closed for a moment, since nothing is ever taken out of that.
func bringBack(ctx context.Context, tx *inventory.Tx, org identity.OrgID, now time.Time, warning time.Duration) error {
	fail := func(err error) error { return fmt.Errorf("results: reopening ports that may not have closed: %w", err) }
	rows, _ := tx.Query(ctx, `SELECT address_space_id, ip, transport, port, at FROM doubted_closings WHERE org_id = $1 AND back AND NOT held ORDER BY address_space_id, ip, transport, port LIMIT 200`, org)
	type closing struct {
		Space     string
		IP        netip.Addr
		Transport string
		Port      uint32
		At        time.Time
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[closing])
	if err != nil {
		return fail(err)
	}
	for _, c := range list {
		if _, err := tx.Exec(ctx, `SELECT FROM addresses WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 FOR UPDATE`, org, c.Space, c.IP); err != nil {
			return fail(err)
		}
		a := &applier{Tx: tx, org: org, space: c.Space}
		s, p := &row{place: place{c.Transport, c.Port}, service: &enrichv1.Service{}}, place{c.Transport, c.Port}
		var device identity.DeviceID
		var generation int64
		var b []byte
		// Only if the address still is that device's, and nothing has opened there since.
		err := tx.QueryRow(ctx, `
			SELECT b.device_id, b.generation, h.service, h.since, h.last_seen, h.worker_id, h.own_looks FROM active_service_history h JOIN bindings b USING (org_id, address_space_id, ip)
			WHERE h.org_id = $1 AND h.address_space_id = $2 AND h.ip = $3 AND h.transport = $4 AND h.port = $5 AND h.ended_at = $6 AND h.end_reason = 'closed'
				AND b.closed_at IS NULL AND NOT b.contested AND `+sameDevice("h")+`
				AND NOT EXISTS (SELECT 1 FROM active_services s WHERE s.org_id = $1 AND s.address_space_id = $2 AND s.ip = $3 AND s.transport = $4 AND s.port = $5)`, org, c.Space, c.IP, c.Transport, c.Port, c.At).
			Scan(&device, &generation, &b, &s.since, &s.lastSeen, &s.worker, &s.own)
		if errors.Is(err, pgx.ErrNoRows) {
			if _, err := a.settled(ctx, c.IP, p); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return fail(err)
		}
		if err := proto.Unmarshal(b, s.service); err != nil {
			return fail(err)
		}
		s.first, s.service.Screenshot = s.since, nil // the picture may be gone
		if err := a.write(ctx, c.IP, generation, device, s, s.service, s.lastSeen, 0, false); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE active_services SET worker_id = $6, own_looks = $7 WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
			org, c.Space, c.IP, c.Transport, c.Port, s.worker, s.own); err != nil {
			return fail(err)
		}
		// If its certificate was about to expire by then, people have heard of that.
		if err := a.warned(ctx, c.IP, p, c.At.Add(warning)); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE doubted_closings SET held = true, back = false WHERE org_id = $1 AND address_space_id = $2 AND ip = $3 AND transport = $4 AND port = $5`,
			org, c.Space, c.IP, c.Transport, c.Port); err != nil {
			return fail(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE enrichment_schedule s SET due_at = least(s.due_at, $4::timestamptz) WHERE s.org_id = $1 AND s.device_id = $2 AND s.address_space_id = $3 AND s.due_at <> 'infinity'
			AND NOT s.cancelled AND NOT `+issued, org, device, c.Space, now.Add(lookAgain)); err != nil {
			return fail(err)
		}
		if err := restoreReopenedToLast(ctx, tx, org, device, c.Space, c.IP, p, s.service); err != nil {
			return err
		}
		tx.Touch(device)
	}
	// What's only here to be counted, and what's in doubt about a port that's gone for another reason.
	if _, err := tx.Exec(ctx, `DELETE FROM doubted_closings d WHERE d.org_id = $1 AND (NOT d.held AND NOT d.back AND d.told AND d.at < $2 OR d.held AND NOT `+isBusy+` AND d.at < $3 OR d.held AND d.at < $4 OR d.held AND NOT EXISTS (SELECT 1 FROM active_services s
		WHERE s.org_id = d.org_id AND s.address_space_id = d.address_space_id AND s.ip = d.ip AND s.transport = d.transport AND s.port = d.port))`, org, now.Add(-6*sameTime), now.Add(-forgetDoubt), now.Add(-busyForgotten)); err != nil {
		return fail(err)
	}
	return nil
}
