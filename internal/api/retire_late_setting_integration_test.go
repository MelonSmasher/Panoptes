//go:build integration

package api

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

// The switch stops answering before automatic retirement is enabled.
// Only the sweeps themselves can establish what the eye heard and only
// ingest can report how far it has caught up.
func TestIntegrationRetirementLateSetting(t *testing.T) {
	f, east, id, _, _, _ := retirementFixture(t)
	f.exec(`DELETE FROM infrastructure_sweep_replies`)
	f.exec(`DELETE FROM single_caught_up`)
	f.exec(`DELETE FROM infrastructure_silent_days`)
	f.exec(`UPDATE infrastructure_contact SET sweep_since=NULL,swept_at=NULL,sweep_version=NULL,sweep_eye_id=NULL,sweep_range_id=NULL,sweep_answered=NULL`)
	f.exec(`UPDATE infrastructure_state SET answered_at=now()-interval '169 hours',read_here_at=now()-interval '169 hours' WHERE infrastructure_device_id=$1`, id)
	nc := natstest.Start(t).Admin(t)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := ingest.EnsureStream(t.Context(), js, 64<<20, 1); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var clock atomic.Int64
	clock.Store(int64(2 * time.Hour))
	role, err := ingest.New(f.pool, nc, ingest.Config{Now: func() time.Time { return time.Now().Add(time.Duration(clock.Load())) }}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	publish := func(name string, at time.Time, host byte) {
		t.Helper()
		target := &envelopev1.RangeTarget{RangeId: "office", AddressSpaceId: "lan", InterfaceName: proto.String("eth0"), Prefix: &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 0}, Length: 24}}
		h := &envelopev1.SnapshotHeader{SnapshotId: name, Method: envelopev1.Method_METHOD_ARP_SWEEP, Target: &envelopev1.Target{Target: &envelopev1.Target_Range{Range: target}}, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Minute)), Complete: true}
		if host == 10 {
			h.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, Message: "other replies discarded"}}
		}
		row := &envelopev1.ArpSweepRow{Ip: []byte{192, 0, 2, host}, Mac: []byte{0, 0, 0x5e, 0, 0x53, host}, RepliedAt: timestamppb.New(at.Add(time.Second))}
		snap := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: h, Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{Rows: []*envelopev1.ArpSweepRow{row}}}}
		raw, err := proto.Marshal(&envelopev1.Envelope{SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: name, Kind: envelopev1.Kind_KIND_SNAPSHOT, CreatedAt: h.CompletedAt, ConfigVersion: proto.Uint64(east.config().GetVersion()), Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", ProducerId: "east", SiteId: proto.String("hq")}, Payload: &envelopev1.Envelope_Snapshot{Snapshot: snap}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := js.Publish(ctx, "obs.acme.hq.east.snapshot", raw); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(what, query string) {
		t.Helper()
		for start := time.Now(); ; {
			var ready bool
			if err := f.pool.QueryRow(ctx, "SELECT EXISTS("+query+")").Scan(&ready); err != nil {
				t.Fatal(err)
			}
			if ready {
				return
			}
			if time.Since(start) > 25*time.Second {
				var mark string
				if err := f.pool.QueryRow(ctx, `SELECT coalesce((SELECT row_to_json(s)::text FROM single_caught_up s),'no report')`).Scan(&mark); err != nil {
					t.Fatal(err)
				}
				t.Fatalf("%s did not arrive (%s)", what, mark)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	publish("while-alive", now.Add(-167*time.Hour-50*time.Minute), 10)
	done := make(chan error, 1)
	go func() { done <- role.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	}()
	wait("reply while off", `SELECT FROM infrastructure_sweep_replies WHERE eye_id='east' AND probe=-1`)
	wait("jump ahead", `SELECT FROM single_caught_up WHERE seen>now()+interval '1 hour'`)
	// Advance three days beyond the eye's seven-day outbox. Move the
	// whole observation, including the 26 hours in which a miss would
	// be doubtful. Neither a reply nor a delivery mark is manufactured.
	f.exec(`UPDATE infrastructure_sweep_replies SET latest=latest-interval '3 days',while_read=while_read-interval '3 days'
		WHERE infrastructure_device_id=$1`, id)
	f.exec(`UPDATE infrastructure_state SET answered_at=answered_at-interval '3 days',read_here_at=read_here_at-interval '3 days'
		WHERE infrastructure_device_id=$1`, id)
	f.exec(`UPDATE infrastructure_contact SET confirmed_at=confirmed_at-interval '3 days',there_at=there_at-interval '3 days',
		doubtful=(SELECT coalesce(range_agg(tstzrange(lower(v)-interval '3 days',upper(v)-interval '3 days','[]')),'{}') FROM unnest(doubtful) v)
		WHERE infrastructure_device_id=$1`, id)
	// The following week has timeouts on seven distinct days. This eye
	// heard other devices throughout, but never this one again.
	f.exec(`INSERT INTO infrastructure_silent_days(org_id,infrastructure_device_id,day,at,reason)
 SELECT 'acme',$1,(at AT TIME ZONE 'UTC')::date,at,'sweep' FROM (SELECT now()-interval '1 hour'-interval '1 day'*n AS at FROM generate_series(0,6)n) s`, id)
	f.exec(`UPDATE organizations SET gear_silent_weeks=1`)
	// Correct the clock without restarting the consumer. Give it a
	// continuous minute to prove the last sweep reached the database.
	// Let the consumer report an empty queue at each step. A publication
	// in the middle of a clock step might still be awaiting acknowledgement.
	clock.Store(-int64(90 * time.Second))
	wait("clock correction", `SELECT FROM single_caught_up WHERE seen<now()-interval '80 seconds' AND since=seen`)
	clock.Store(-int64(45 * time.Second))
	wait("next report", `SELECT FROM single_caught_up WHERE seen>now()-interval '65 seconds' AND seen<now()`)
	publish("miss", now.Add(-12*time.Minute), 15)
	publish("last", now.Add(-8*time.Minute), 15)
	wait("last sweep", `SELECT FROM infrastructure_contact WHERE sweep_since IS NOT NULL AND swept_at>now()-interval '9 minutes'`)
	clock.Store(0)
	wait("delivery", `SELECT FROM single_caught_up WHERE drained_at>=(SELECT received_at FROM eye_heartbeats WHERE eye_id='east') AND seen-since>=interval '1 minute' AND seen>now()-interval '30 seconds'`)
	if err := f.srv.retireGear(ctx); err != nil {
		t.Fatal(err)
	}
	var out bool
	var why string
	if err := f.pool.QueryRow(ctx, `SELECT retired_after IS NOT NULL,coalesce(retirement_question,'') FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&out, &why); err != nil || !out {
		var contact string
		if e := f.pool.QueryRow(ctx, `SELECT row_to_json(c)::text FROM infrastructure_contact c WHERE infrastructure_device_id=$1`, id).Scan(&contact); e != nil {
			t.Fatal(e)
		}
		t.Fatalf("retired %t (%s): %v, %s", out, why, err, contact)
	}
}
