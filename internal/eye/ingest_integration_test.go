//go:build integration

package eye

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
)

// TestIntegrationIngestTakesWhatTheEyeSends sends a snapshot in many chunks, and a gap marker
// for a loss, the way that the eye does. Ingest checks every message, and refuses those that
// aren't what the contract says.
func TestIntegrationIngestTakesWhatTheEyeSends(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	for _, stmt := range []string{
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'home')`,
		`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
			VALUES ('acme', 'office', 'hq', 'home', 'east', 'attached', '198.50.0.0/15', 'vlan30')`,
	} {
		if _, err := i.DB.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	quiet := slog.New(slog.DiscardHandler)
	role, err := ingest.New(i.DB.App, i.NATS.Service(t, permissions.Ingest), ingest.Config{}, quiet)
	if err != nil {
		t.Fatal(err)
	}
	// Everything is smaller here than in a real eye, but for its size it's the same.
	box := openBox(t, outbox.Options{MaxBytes: 20_000})
	records := newRecorder(box, quiet)
	records.chunk = 1000
	at := time.Now().Add(-time.Minute)
	sweep := func(id string, rows int) *envelopev1.SnapshotChunk {
		s := arpSnapshot(rows)
		for _, r := range s.GetArpSweep().GetRows() {
			r.RepliedAt = timestamppb.New(at)
		}
		s.Header.SnapshotId, s.Header.StartedAt, s.Header.CompletedAt = id, timestamppb.New(at), timestamppb.New(at.Add(time.Second))
		s.Header.Target = &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
			RangeId: "office", AddressSpaceId: "home", Prefix: ipPrefix("198.50.0.0/15"),
		}}}
		return s
	}
	records.snapshot(1, sweep("toolarge", 2000)) // it doesn't fit into the outbox
	if h := box.Health(); h.Messages != 1 {
		t.Fatalf("there are %d messages, and not only a marker", h.Messages)
	}
	records.snapshot(1, sweep("inchunks", 200))
	records.add([]*envelopev1.Envelope{passiveEnvelope(collect.Event{ConfigVersion: 1, Event: &envelopev1.PassiveEvent{
		Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, ObservedAt: timestamppb.New(at),
		Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("home")}, Source: &envelopev1.PacketSource{Mac: []byte{0, 0, 0x5e, 0, 0x53, 1}},
		Event: &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
			Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST, SenderMac: []byte{0, 0, 0x5e, 0, 0x53, 1}, SenderIp: ipv4(1),
			TargetMac: make([]byte, 6), TargetIp: ipv4(2),
		}},
	}})})
	sent := box.Health().Messages

	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	t.Cleanup(func() { cancel(); running.Wait() })
	running.Go(func() {
		if err := role.Run(ctx); err != nil {
			t.Errorf("ingest: %v", err)
		}
	})
	c, err := newCourier(box, i.NATS.Eye(t, "acme", "hq", "east"), func() bus.Eye { return bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"} }, quiet)
	if err != nil {
		t.Fatal(err)
	}
	running.Go(func() { c.run(ctx) })

	if sent < 4 {
		t.Errorf("it's only %d messages, so the snapshot isn't in several chunks", sent)
	}
	count := func(sql string) (n int) {
		t.Helper()
		if err := i.DB.App.QueryRow(t.Context(), sql).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	waitFor(t, "the gap is recorded", func() bool {
		return count(`SELECT count(*) FROM collection_gaps WHERE eye_id = 'east' AND reason = 'outbox_size'`) == 1
	})
	waitFor(t, "the snapshot is whole", func() bool { return count(`SELECT count(*) FROM bindings`) == 200 })
	for what, n := range role.Counts() {
		if n > 0 {
			t.Errorf("ingest counts %d of %s", n, what)
		}
	}
}
