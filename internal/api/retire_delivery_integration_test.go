//go:build integration

package api

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
)

// A successful reading is already at the broker. Both API processes may
// get the switch lock before ingest does, even with a healthy consumer.
func TestIntegrationRetirementDelivery(t *testing.T)   { retirementDelivery(t, false) }
func TestIntegrationReturnBetweenReports(t *testing.T) { retirementDelivery(t, true) }

func retirementDelivery(t *testing.T, between bool) {
	f, east, id, _, witness, beat := retirementFixture(t)
	f.exec(`UPDATE organizations SET gear_silent_weeks=2 WHERE org_id='acme'`)
	f.exec(`UPDATE infrastructure_state SET read_here_days=datemultirange(daterange((now() AT TIME ZONE 'UTC')::date-14,(now() AT TIME ZONE 'UTC')::date,'[]')) WHERE infrastructure_device_id=$1`, witness)
	nc := natstest.Start(t).Admin(t)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := ingest.EnsureStream(t.Context(), js, 64<<20, 1); err != nil {
		t.Fatal(err)
	}
	role, err := ingest.New(f.pool, nc, ingest.Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	snapshot := &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
		SnapshotId: "back", Method: envelopev1.Method_METHOD_SNMP_SYSTEM,
		Target:    &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: id}}},
		StartedAt: timestamppb.New(now.Add(-25 * time.Second)), CompletedAt: timestamppb.New(now.Add(-20 * time.Second)), Complete: true,
		SnmpEngine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04example"), Boots: 3, Seconds: 600},
	}, Rows: &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("back")}}}
	if between {
		engine := snapshot.GetHeader().GetSnmpEngine().GetId()
		f.exec(`UPDATE infrastructure_snmp SET engine_id=$2 WHERE infrastructure_device_id=$1`, id, engine)
		f.exec(`INSERT INTO infrastructure_hardware(org_id,infrastructure_device_id,first_at,last_at,engine_id,serial_numbers) VALUES ('acme',$1,now()-interval '25 days',now()-interval '17 days',$2,'{old-serial}')`, id, engine)
		snapshot.GetSnmpSystem().Units = []*envelopev1.PhysicalUnitRow{{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, SerialNumber: proto.String("old-serial")}}
		beat(&eyev1.OutboxStatus{})
	}
	raw, err := proto.Marshal(&envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: "back", Kind: envelopev1.Kind_KIND_SNAPSHOT,
		CreatedAt: timestamppb.New(now), ConfigVersion: proto.Uint64(east.config().GetVersion()),
		Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", ProducerId: "east", SiteId: proto.String("hq")},
		Payload:  &envelopev1.Envelope_Snapshot{Snapshot: snapshot},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := js.Publish(t.Context(), "obs.acme.hq.east.snapshot", raw); err != nil {
		t.Fatal(err)
	}
	if !between {
		beat(&eyev1.OutboxStatus{})
		f.exec(`UPDATE single_caught_up SET drained_at=now()-interval '30 seconds'`)
	}
	// Force the dangerous ordering. The broker keeps the reading until
	// both retirement transactions have had a chance to change the config.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	second := &Server{cfg: f.srv.cfg, pool: f.pool, now: f.srv.now, log: f.srv.log}
	results := make(chan error, 2)
	for _, s := range []*Server{f.srv, second} {
		go func() { results <- s.retireGear(ctx) }()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	var retired bool
	if err := f.pool.QueryRow(ctx, `SELECT out_of_service_at IS NOT NULL FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&retired); err != nil || retired != between {
		t.Fatalf("the reading was still waiting: retired=%v, %v", retired, err)
	}
	// A previous clock step must not freeze the delivery mark. Wait for
	// ingest itself to replace it after consuming the reading.
	f.exec(`UPDATE single_caught_up SET seen=now()+interval '2 days',drained_at=NULL`)
	done := make(chan error, 1)
	go func() { done <- role.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("stopping ingest: %v", err)
		}
	}()
	for start := time.Now(); ; {
		var back bool
		query := `SELECT answered_at>now()-interval '2 minutes' AND coalesce((SELECT seen<=now() AND drained_at>=answered_at FROM single_caught_up),false) FROM infrastructure_state WHERE infrastructure_device_id=$1`
		if between {
			query = `SELECT EXISTS(SELECT FROM gear_daily WHERE infrastructure_device_id=$1 AND serial_numbers='{old-serial}')`
		}
		if err := f.pool.QueryRow(ctx, query, id).Scan(&back); err != nil {
			t.Fatal(err)
		}
		if back {
			break
		}
		if time.Since(start) > 25*time.Second {
			t.Fatal("the signed reading or the new delivery mark did not arrive")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if between {
		if err := f.srv.checkReturns(ctx); err != nil {
			t.Fatal(err)
		}
		requireBack(t, f, id, "Old switch", "192.0.2.10")
		return
	}
	beat(&eyev1.OutboxStatus{})
	if err := f.srv.retireGear(ctx); err != nil {
		t.Fatal(err)
	}
	if err := f.pool.QueryRow(ctx, `SELECT out_of_service_at IS NOT NULL FROM infrastructure_devices WHERE infrastructure_device_id=$1`, id).Scan(&retired); err != nil || retired {
		t.Fatalf("switch came back: retired=%v, %v", retired, err)
	}
}
