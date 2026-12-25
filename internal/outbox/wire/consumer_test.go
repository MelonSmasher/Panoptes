package wire

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

func encode(t *testing.T, m proto.Message) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func consumer(t *testing.T, pattern, org string, log *slog.Logger) *Consumer {
	t.Helper()
	c, err := NewConsumer(pattern, org, log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDecode(t *testing.T) {
	t.Parallel()
	c := consumer(t, EnrichJobs, "acme", slog.New(slog.DiscardHandler))
	for name, body := range map[string]proto.Message{
		"google.protobuf.StringValue": wrapperspb.String("job"),
		"google.protobuf.BytesValue":  wrapperspb.Bytes([]byte("an older kind of job")),
	} {
		header := nats.Header{TypeHeader: {name}, nats.MsgIdHdr: {"id-1"}}
		m, err := c.Decode("enrich.acme.lan.dev1", header, encode(t, body))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !proto.Equal(m.Body, body) {
			t.Errorf("the body is %v, want %v", m.Body, body)
		}
		if m.ID != "id-1" || m.Subject != "enrich.acme.lan.dev1" || m.OrgID != "acme" || !slices.Equal(m.Rest, []string{"lan", "dev1"}) {
			t.Errorf("the message is %+v", m)
		}
	}
}

func TestDecodeRefuses(t *testing.T) {
	t.Parallel()
	log := slog.New(slog.DiscardHandler)
	const event, trigger = "panoptes.events.v1.Event", "panoptes.events.v1.IndexTrigger"
	good := encode(t, newDevice("acme", "dev1"))
	newer := newDevice("acme", "dev1")
	newer.Detail = nil
	newer.ProtoReflect().SetUnknown([]byte{0xc2, 0x3e, 0x00}) // field 1000, empty: a later event
	for _, tt := range []struct {
		what, subject, typ string
		data               []byte
		want               error
	}{
		{"no type", "evt.acme.device.new", "", good, ErrUnknownType},
		{"a type nobody knows", "evt.acme.device.new", "panoptes.events.v9.Event", good, ErrUnknownType},
		{"another pattern's type", "evt.acme.device.new", trigger, good, ErrUnknownType},
		{"an event newer than this program", "evt.acme.device.levitated", event, encode(t, newer), ErrUnknownType},
		{"another pattern's subject", "idx.acme.dev1", event, good, ErrWrongSubject},
		{"another organization's subject", "evt.other.device.new", event, encode(t, newDevice("other", "dev1")), ErrWrongSubject},
		{"another organization in the message", "evt.acme.device.new", event, encode(t, newDevice("other", "dev1")), ErrWrongSubject},
		{"another event's subject", "evt.acme.device.stale", event, good, ErrWrongSubject},
		{"garbage", "evt.acme.device.new", event, []byte{0xff}, ErrMalformed},
	} {
		_, err := consumer(t, Events, "acme", log).Decode(tt.subject, nats.Header{TypeHeader: {tt.typ}}, tt.data)
		if !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", tt.what, err, tt.want)
		}
	}
	if _, err := consumer(t, Events, "acme", log).Decode("evt.acme.device.new", nil, good); !errors.Is(err, ErrUnknownType) {
		t.Errorf("no headers at all: %v, want ErrUnknownType", err)
	}
	// Without an organization of its own, a consumer takes everyone's.
	if _, err := consumer(t, Events, "", log).Decode("evt.other.device.new", nats.Header{TypeHeader: {event}},
		encode(t, newDevice("other", "dev1"))); err != nil {
		t.Errorf("a consumer for every organization: %v", err)
	}
}

// If the package that registers a type isn't linked in, a consumer that started anyway would
// terminate every message it was sent.
func TestNewConsumerNeedsAType(t *testing.T) {
	t.Parallel()
	if _, err := NewConsumer(Commands, "", slog.New(slog.DiscardHandler)); !errors.Is(err, ErrUnknownType) {
		t.Errorf("NewConsumer for a pattern without a type: %v, want ErrUnknownType", err)
	}
}

func TestOpenTerminatesWhatItCannotRead(t *testing.T) {
	t.Parallel()
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT,
		JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	nc, err := nats.Connect("nats://" + srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := js.CreateStream(t.Context(), jetstream.StreamConfig{
		Name: "IDX", Subjects: []string{"idx.>"}, Retention: jetstream.WorkQueuePolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	const ackWait = 200 * time.Millisecond
	sub, err := stream.CreateConsumer(t.Context(), jetstream.ConsumerConfig{
		Durable: "indexer", AckPolicy: jetstream.AckExplicitPolicy, AckWait: ackWait,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"panoptes.events.v9.IndexTrigger", "panoptes.events.v1.IndexTrigger"} {
		if _, err := js.PublishMsg(t.Context(), &nats.Msg{
			Subject: "idx.acme.dev1", Header: nats.Header{TypeHeader: {typ}, nats.MsgIdHdr: {"id of " + typ}},
			Data: encode(t, &eventsv1.IndexTrigger{OrgId: "acme", DeviceId: "dev1"}),
		}); err != nil {
			t.Fatal(err)
		}
	}
	fetch := func(wait time.Duration) jetstream.Msg {
		t.Helper()
		batch, err := sub.Fetch(1, jetstream.FetchMaxWait(wait))
		if err != nil {
			t.Fatal(err)
		}
		msg := <-batch.Messages()
		if err := batch.Error(); err != nil {
			t.Fatal(err)
		}
		return msg
	}

	var logged bytes.Buffer
	c := consumer(t, IndexTriggers, "acme", slog.New(slog.NewTextHandler(&logged, nil)))
	if m, ok := c.Open(fetch(10 * time.Second)); ok {
		t.Fatalf("Open took a type it doesn't know: %+v", m)
	}
	if c.Dropped() != 1 {
		t.Errorf("Dropped() = %d, want 1", c.Dropped())
	}
	for _, want := range []string{"idx.acme.dev1", "id of panoptes.events.v9.IndexTrigger", ErrUnknownType.Error()} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log doesn't mention %q:\n%s", want, &logged)
		}
	}

	// It isn't in the way of the next one, which is fine.
	msg := fetch(10 * time.Second)
	m, ok := c.Open(msg)
	if !ok {
		t.Fatalf("Open refused a good message:\n%s", &logged)
	}
	if tr := m.Body.(*eventsv1.IndexTrigger); tr.GetDeviceId() != "dev1" {
		t.Errorf("the trigger is for %q, want dev1", tr.GetDeviceId())
	}
	if err := msg.Ack(); err != nil {
		t.Fatal(err)
	}
	// And it never comes back: not after the time an unacknowledged message would, and it has
	// left the work queue.
	if msg := fetch(5 * ackWait); msg != nil {
		t.Errorf("message %q was delivered again", msg.Headers().Get(nats.MsgIdHdr))
	}
	info, err := stream.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.State.Msgs != 0 || c.Dropped() != 1 {
		t.Errorf("%d messages are left and %d were dropped, want 0 and 1", info.State.Msgs, c.Dropped())
	}
}
