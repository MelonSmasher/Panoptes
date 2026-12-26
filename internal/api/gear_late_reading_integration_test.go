//go:build integration

package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// A switch gets another login or port, and a reading from before arrives after that: one that was under way, or what an eye has kept
// that was away. It says nothing about the new one, so the network around the switch doesn't get that. A reading from after it does.
// For another passphrase, see TestIntegrationALoginThatChangesMakesNoNetwork.
func TestIntegrationNetworkDecisionLateReading(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]func(t *testing.T, y *yard, id string){
		"another login": func(t *testing.T, y *yard, id string) {
			other := call(t, y.s.CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Other", Access: v3("other")}).GetLogin().GetLoginId()
			call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: readBy("east", "sw-one", "10.0.0.1"), Access: &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: other}}})
		},
		"back on the right port": func(t *testing.T, y *yard, id string) {
			for _, port := range []uint32{1161, 161} {
				set := readBy("east", "sw-one", "10.0.0.1")
				set.Port = port
				call(t, y.s.UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: id, Settings: set})
			}
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			y := aloneYard(t)
			y.hasRange("10.0.0.0/24")
			id := y.byHand("sw-one", "10.0.0.1", y.sharedGear(), true)
			before := y.east.config().GetVersion()

			nc := natstest.Start(t).Admin(t)
			js, err := jetstream.New(nc)
			if err != nil {
				t.Fatal(err)
			}
			if err := ingest.EnsureStream(t.Context(), js, 64<<20, 1); err != nil {
				t.Fatal(err)
			}
			role, err := ingest.New(y.pool, nc, ingest.Config{}, slog.New(slog.DiscardHandler))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- role.Run(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			}()
			sent := 0
			reading := func(version uint64) {
				t.Helper()
				sent++
				at, name := time.Now().Add(-time.Second), fmt.Sprintf("reading-%d", sent)
				raw, err := proto.Marshal(&envelopev1.Envelope{
					SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1, MessageId: name, Kind: envelopev1.Kind_KIND_SNAPSHOT, CreatedAt: timestamppb.New(at), ConfigVersion: proto.Uint64(version),
					Producer: &envelopev1.Producer{Type: envelopev1.ProducerType_PRODUCER_TYPE_EYE, OrgId: "acme", ProducerId: "east", SiteId: proto.String("hq")},
					Payload: &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{ChunkCount: 1, Header: &envelopev1.SnapshotHeader{
						SnapshotId: name, Method: envelopev1.Method_METHOD_SNMP_SYSTEM, StartedAt: timestamppb.New(at.Add(-time.Second)), CompletedAt: timestamppb.New(at), Complete: true,
						Target:     &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: id}}},
						SnmpEngine: &envelopev1.SnmpEngine{Id: []byte(engineNo(1)), Boots: 3, Seconds: 600},
					}, Rows: &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysName: proto.String("sw-one")}}}},
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := js.Publish(ctx, "obs.acme.hq.east.snapshot", raw); err != nil {
					t.Fatal(err)
				}
				for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
					if stream, err := js.Stream(ctx, relay.StreamObservations); err == nil {
						consumers := stream.ListConsumers(ctx)
						behind := uint64(1)
						for c := range consumers.Info() {
							behind = c.NumPending + uint64(c.NumAckPending) //nolint:gosec // a count
						}
						if behind == 0 {
							return
						}
					}
					if time.Since(start) > 25*time.Second {
						t.Fatal("the reading wasn't taken")
					}
				}
			}
			change(t, y, id)
			after := y.east.config().GetVersion()
			if after <= before {
				t.Fatalf("the eye's config is %d after %d", after, before)
			}
			reading(before)
			y.tend()
			y.are("after a late reading")
			if got := y.one(`SELECT count(*)::text FROM collection_coverage WHERE target = $1`, id); got != "0" {
				t.Errorf("the late reading counts: %s rows", got)
			}
			reading(after)
			y.tend()
			if n := len(y.made()); n != 1 {
				t.Errorf("after a reading with the new one, there are %d networks", n)
			}
		})
	}
}
