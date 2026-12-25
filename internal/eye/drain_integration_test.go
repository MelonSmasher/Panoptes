//go:build integration

package eye

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// TestMeasureDrain measures how fast an eye's outbox drains, and says how long a full one would
// take. No tier runs it: use `task eye-runtime:drain`. These choose what it measures:
//
//	PANOPTES_DRAIN_MB     how much is in the outbox (default 16)
//	PANOPTES_DRAIN_KIND   small (events) or large (chunks of snapshots; default small)
//	PANOPTES_DRAIN_LIMIT  how many messages the stream takes on one subject (default 0: any number)
//	PANOPTES_DRAIN_READER ingest, or fast for a reader that does nothing (default ingest)
func TestMeasureDrain(t *testing.T) {
	setting := func(name, otherwise string) string {
		if v := os.Getenv("PANOPTES_DRAIN_" + name); v != "" {
			return v
		}
		return otherwise
	}
	number := func(name, otherwise string) int {
		n, err := strconv.Atoi(setting(name, otherwise))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	size, limit := int64(number("MB", "16"))<<20, number("LIMIT", "0")
	kind, reader := setting("KIND", "small"), setting("READER", "ingest")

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
	js, err := jetstream.New(i.NATS.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	var stream jetstream.Stream
	waitFor(t, "the relay makes the stream", func() bool {
		_, err := js.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
		if err == nil {
			stream, err = js.Stream(t.Context(), relay.StreamObservations)
		}
		return err == nil
	})
	cfg := stream.CachedInfo().Config
	cfg.MaxMsgsPerSubject, cfg.DiscardNewPerSubject = -1, false
	if limit > 0 {
		cfg.MaxMsgsPerSubject, cfg.DiscardNewPerSubject = int64(limit), true
	}
	// The relay puts its own settings back once a minute.
	hold := func() {
		info, err := stream.Info(t.Context())
		if err == nil && (info.Config.MaxMsgsPerSubject != cfg.MaxMsgsPerSubject || info.Config.DiscardNewPerSubject != cfg.DiscardNewPerSubject) {
			_, err = js.UpdateStream(t.Context(), cfg)
		}
		if err != nil {
			t.Errorf("setting the limit: %v", err)
		}
	}

	box, err := outbox.Open(filepath.Join(t.TempDir(), "outbox.db"), outbox.Options{Owner: "acme/east", MaxBytes: 4 << 30})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = box.Close() }()
	fill(t, box, size, kind)
	before := box.Health()
	hold()

	quiet := slog.New(slog.DiscardHandler)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	stop := func() { cancel(); running.Wait() }
	defer stop()
	if reader == "ingest" {
		role, err := ingest.New(i.DB.App, i.NATS.Service(t, permissions.Ingest), ingest.Config{}, quiet)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { t.Logf("ingest has left out: %v", role.Counts()) }()
		running.Go(func() {
			if err := role.Run(ctx); err != nil {
				t.Errorf("ingest: %v", err)
			}
		})
	} else {
		c, err := js.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
		if err != nil {
			t.Fatal(err)
		}
		reading, err := c.Consume(func(m jetstream.Msg) { _ = m.Ack() })
		if err != nil {
			t.Fatal(err)
		}
		defer reading.Stop()
	}
	nc := i.NATS.Eye(t, "acme", "hq", "east")
	c, err := newCourier(box, nc, func() bus.Eye { return bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"} }, quiet)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	running.Go(func() { c.run(ctx) })
	running.Go(func() {
		for pause(ctx, 50*time.Millisecond, nil) {
			hold()
		}
	})
	said := began
	// Whoever looks for floods has to allow for the most that an eye sends within some seconds.
	type sample struct {
		at   time.Time
		sent uint64
	}
	var samples []sample
	fastest := 0.0
	wait := func(what string, done func() bool) time.Duration {
		for !done() {
			time.Sleep(20 * time.Millisecond)
			now := sample{time.Now(), nc.Stats().OutMsgs}
			samples = append(samples, now)
			for now.at.Sub(samples[0].at) >= 5*time.Second {
				fastest = max(fastest, float64(now.sent-samples[0].sent)/now.at.Sub(samples[0].at).Seconds())
				samples = samples[1:]
			}
			if time.Since(said) > 30*time.Second {
				t.Logf("%v: %d messages are left", time.Since(began).Round(time.Second), box.Health().Messages)
				said = time.Now()
			}
		}
		took := time.Since(began)
		full := time.Duration(float64(took) * outbox.DefaultMaxBytes / float64(before.Bytes))
		t.Logf("%s, %s messages, limit %d: %s after %v: %.0f messages/s, %.2f MB/s; %v for %d MB",
			reader, kind, limit, what, took.Round(10*time.Millisecond), float64(before.Messages)/took.Seconds(),
			float64(before.Bytes)/1e6/took.Seconds(), full.Round(time.Second), outbox.DefaultMaxBytes>>20)
		return took
	}
	t.Logf("the outbox has %d messages, %d bytes", before.Messages, before.Bytes)
	wait("the outbox is empty", func() bool { return box.Health().Messages == 0 })
	wait("everything is read", func() bool {
		info, err := stream.Info(t.Context())
		return err == nil && info.State.Msgs == 0
	})
	t.Logf("the eye has sent %d messages, with those that were refused; at most %.0f a second over 5 seconds", nc.Stats().OutMsgs, fastest)
	if err := c.health(); err != nil {
		t.Errorf("the courier has the problem %v", err)
	}
}

// fill puts so many bytes into an outbox. They were collected over the last hours.
func fill(t *testing.T, box *outbox.Outbox, size int64, kind string) {
	t.Helper()
	at := time.Now().Add(-6 * time.Hour)
	for n := 0; box.Health().Bytes < size; {
		var list []*envelopev1.Envelope
		if kind == "large" {
			at = at.Add(5 * time.Second)
			s := arpSnapshot(5000) // a large site, and about a quarter of a megabyte
			for n, r := range s.GetArpSweep().GetRows() {
				r.RepliedAt = timestamppb.New(at)
				r.Mac = []byte{0, 0, 0x5e, 1, byte(n >> 8), byte(n)} // or one host would seem to answer for many
			}
			s.Header.SnapshotId, s.Header.StartedAt, s.Header.CompletedAt = ulid.Make().String(), timestamppb.New(at), timestamppb.New(at.Add(time.Second))
			s.Header.Target = &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
				RangeId: "office", AddressSpaceId: "home", Prefix: ipPrefix("198.50.0.0/15"),
			}}}
			for _, chunk := range split(s, maxChunk) {
				env := envelope(1)
				env.Kind, env.Payload = envelopev1.Kind_KIND_SNAPSHOT, &envelopev1.Envelope_Snapshot{Snapshot: chunk}
				list = append(list, env)
			}
		} else {
			for range gatherMax {
				n++
				at = at.Add(10 * time.Millisecond)
				host := n % 200
				mac := []byte{0, 0, 0x5e, 0, 0x53, byte(host)}
				list = append(list, passiveEnvelope(collect.Event{ConfigVersion: 1, Event: &envelopev1.PassiveEvent{
					Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, ObservedAt: timestamppb.New(at),
					Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("home")}, Source: &envelopev1.PacketSource{Mac: mac},
					Event: &envelopev1.PassiveEvent_Arp{Arp: &envelopev1.ArpEvent{
						Operation: envelopev1.ArpOperation_ARP_OPERATION_REQUEST, SenderMac: mac, SenderIp: ipv4(host + 1),
						TargetMac: make([]byte, 6), TargetIp: ipv4(host + 2),
					}},
				}}))
			}
		}
		if err := box.Add(list...); err != nil {
			t.Fatal(err)
		}
	}
}
