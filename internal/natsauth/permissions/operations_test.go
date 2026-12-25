package permissions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"

	observations "github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// These tests do what the identities are there for, with the clients that they'd use, and
// then what a hijacked one might try.

// A plant is a bus with its streams, set up by the relay's own identity.
type plant struct {
	*bus
	relay   *client
	relayJS jetstream.JetStream
	api     *client
	admin   jetstream.JetStream
}

func startPlant(t *testing.T) *plant {
	t.Helper()
	b := startBus(t)
	p := &plant{bus: b, relay: b.service(t, Relay), api: b.service(t, API)}
	p.relayJS, p.admin = p.relay.jetStream(t), b.admin(t).jetStream(t)
	if err := relay.EnsureStreams(t.Context(), p.relayJS, 1); err != nil {
		t.Fatalf("the relay can't create its streams: %v", err)
	}
	return p
}

// configure publishes a config for an eye of acme and makes the consumer it reads it with.
func (p *plant) configure(t *testing.T, eye, config string) {
	t.Helper()
	if _, err := p.relayJS.Publish(t.Context(), wire.EyeConfigSubject("acme", eye), []byte(config)); err != nil {
		t.Fatalf("the relay can't publish a config: %v", err)
	}
	if err := createConfigConsumer(t.Context(), p.api.jetStream(t), "acme", eye); err != nil {
		t.Fatalf("the api can't create the consumer of %s: %v", eye, err)
	}
}

func createConfigConsumer(ctx context.Context, js jetstream.JetStream, org, eye string) error {
	_, err := js.CreateOrUpdateConsumer(ctx, natsauth.EyeConfigStream, jetstream.ConsumerConfig{
		Durable:       natsauth.EyeConfigConsumer(org, eye),
		FilterSubject: wire.EyeConfigSubject(org, eye),
		DeliverPolicy: jetstream.DeliverLastPerSubjectPolicy,
		AckPolicy:     jetstream.AckExplicitPolicy,
	})
	return err
}

// config returns what the bucket holds for an eye.
func (p *plant) config(t *testing.T, eye string) *jetstream.RawStreamMsg {
	t.Helper()
	stream, err := p.admin.Stream(t.Context(), natsauth.EyeConfigStream)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := stream.GetLastMsgForSubject(t.Context(), wire.EyeConfigSubject("acme", eye))
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// pull reads from a consumer without looking it up first, which eyes and workers may not.
func (c *client) pull(t *testing.T, stream, consumer string) *nats.Subscription {
	t.Helper()
	js, err := c.JetStream()
	if err != nil {
		t.Fatal(err)
	}
	sub, err := js.PullSubscribe("", "", nats.Bind(stream, consumer), nats.SkipConsumerLookup())
	if err != nil {
		t.Fatalf("%s: %v", c.name, err)
	}
	return sub
}

func fetchOne(t *testing.T, sub *nats.Subscription) *nats.Msg {
	t.Helper()
	msgs, err := sub.Fetch(1, nats.MaxWait(10*time.Second))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("fetched %d messages, and got the error %v", len(msgs), err)
	}
	return msgs[0]
}

func TestEyeReadsItsConfig(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	p.configure(t, "east", "for east")
	p.configure(t, "west", "for west")

	east := p.eye(t, "hq", "east")
	sub := east.pull(t, natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", "east"))
	msg := fetchOne(t, sub)
	if string(msg.Data) != "for east" || msg.Subject != "$KV.eye-config.acme.east" {
		t.Errorf("east got %q on %s", msg.Data, msg.Subject)
	}
	if err := msg.AckSync(); err != nil {
		t.Errorf("east can't acknowledge its config: %v", err)
	}
	// Then it waits for the next one.
	p.configure(t, "east", "for east, again")
	if msg := fetchOne(t, sub); string(msg.Data) != "for east, again" {
		t.Errorf("east got %q", msg.Data)
	}
}

func TestEyeObservesAndAnswers(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	ingest := p.service(t, Ingest)
	if err := observations.EnsureStream(t.Context(), p.relayJS, 64<<20, 1); err != nil {
		t.Fatalf("the relay can't create the stream of observations, or ingest's consumer: %v", err)
	}
	east := p.eye(t, "hq", "east")
	if _, err := east.jetStream(t).Publish(t.Context(), natsauth.EyeSubject("obs.acme.hq.east.snapshot"), []byte("rows"),
		jetstream.WithMsgID("1")); err != nil {
		t.Fatalf("east can't publish with an acknowledgement: %v", err)
	}
	// ingest may look its consumer up, so the usual client works.
	consumer, err := ingest.jetStream(t).Consumer(t.Context(), "OBS", "ingest")
	if err != nil {
		t.Fatalf("ingest can't find its consumer: %v", err)
	}
	msg, err := consumer.Next(jetstream.FetchMaxWait(10 * time.Second))
	if err != nil || string(msg.Data()) != "rows" {
		t.Fatalf("ingest read %v, and got the error %v", msg, err)
	}
	if err := msg.DoubleAck(t.Context()); err != nil {
		t.Errorf("ingest can't acknowledge: %v", err)
	}

	if err := east.Publish(natsauth.EyeSubject("hb.acme.east"), []byte("alive")); err != nil {
		t.Fatal(err)
	}
	for reader, want := range map[*client]string{p.api: "alive", p.service(t, Notifier): ""} { // which only hears that there was one
		heartbeats, err := reader.jetStream(t).Consumer(t.Context(), natsauth.HeartbeatStream, reader.name)
		if err != nil {
			t.Fatalf("%s can't hear the eyes: %v", reader.name, err)
		}
		if msg, err := heartbeats.Next(jetstream.FetchMaxWait(10 * time.Second)); err != nil || msg.Subject() != "hb.acme.east" || string(msg.Data()) != want {
			t.Errorf("%s read %v, and got the error %v", reader.name, msg, err)
		}
	}

	// A command, and the one answer to it.
	commands, err := east.SubscribeSync(natsauth.EyeSubject("cmd.acme.east"))
	if err != nil || east.refusedSubscription(t, natsauth.EyeSubject("cmd.acme.east"), "") {
		t.Fatalf("east can't take commands: %v", err)
	}
	for _, asker := range []*client{p.api, ingest} {
		answers, err := asker.SubscribeSync(asker.NewInbox())
		if err != nil {
			t.Fatal(err)
		}
		if err := asker.Flush(); err != nil {
			t.Fatal(err)
		}
		if err := asker.PublishRequest("cmd.acme.east", answers.Subject, []byte("scan now")); err != nil {
			t.Fatal(err)
		}
		command, err := commands.NextMsg(10 * time.Second)
		if err != nil {
			t.Fatalf("east didn't get the command from %s: %v", asker.name, err)
		}
		if err := command.Respond([]byte("scanning")); err != nil {
			t.Fatal(err)
		}
		if answer, err := answers.NextMsg(10 * time.Second); err != nil || string(answer.Data) != "scanning" {
			t.Errorf("%s got the answer %v, and the error %v", asker.name, answer, err)
		}
		_ = command.Respond([]byte("and another thing"))
		if command.Reply == answers.Subject || !east.refusedPublish(t, command.Reply) {
			t.Errorf("east answered %s twice, on %s", asker.name, command.Reply)
		}
	}
}

func TestWorkerDoesAJob(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	for _, space := range []string{"home", "lab"} {
		if _, err := p.relayJS.CreateOrUpdateConsumer(t.Context(), relay.StreamEnrich, jetstream.ConsumerConfig{
			Durable:       natsauth.EnrichConsumer("acme", space),
			FilterSubject: "enrich.acme." + space + ".*",
			AckPolicy:     jetstream.AckExplicitPolicy,
		}); err != nil {
			t.Fatalf("the relay can't create the workers' consumer: %v", err)
		}
		if _, err := p.relayJS.Publish(t.Context(), wire.EnrichSubject("acme", space, "dev1"), []byte("job in "+space)); err != nil {
			t.Fatalf("the relay can't publish a job: %v", err)
		}
	}
	// Unless the relay has made it already, together with the others.
	if _, err := p.admin.Stream(t.Context(), "RESULTS"); errors.Is(err, jetstream.ErrStreamNotFound) {
		if _, err := p.relayJS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "RESULTS", Subjects: []string{"results.>"}}); err != nil {
			t.Fatalf("the relay can't create the stream of results: %v", err)
		}
	}

	w1 := p.worker(t, "w1", "home")
	job := fetchOne(t, w1.pull(t, relay.StreamEnrich, natsauth.EnrichConsumer("acme", "home")))
	if string(job.Data) != "job in home" {
		t.Errorf("w1 got %q", job.Data)
	}
	if err := job.InProgress(); err != nil || w1.refusedPublish(t, job.Reply) {
		t.Errorf("w1 can't say that it's still working: %v", err)
	}
	if _, err := w1.jetStream(t).Publish(t.Context(), natsauth.WorkerSubject("results.acme.home.w1"), []byte("open ports")); err != nil {
		t.Errorf("w1 can't publish its results: %v", err)
	}
	if err := job.AckSync(); err != nil {
		t.Errorf("w1 can't acknowledge its job: %v", err)
	}
	left, err := p.admin.Stream(t.Context(), relay.StreamEnrich)
	if err != nil {
		t.Fatal(err)
	}
	if n := left.CachedInfo().State.Msgs; n != 1 {
		t.Errorf("%d jobs are left, want only the lab's", n)
	}

	// The other address space's job stays where it is.
	if msgs, err := w1.pull(t, relay.StreamEnrich, natsauth.EnrichConsumer("acme", "lab")).Fetch(1, nats.MaxWait(300*time.Millisecond)); len(msgs) > 0 {
		t.Errorf("w1 got the lab's job, with the error %v", err)
	}
	for _, cfg := range []jetstream.ConsumerConfig{
		{Durable: "mine", FilterSubject: "enrich.acme.lab.*", AckPolicy: jetstream.AckExplicitPolicy},
		{Durable: natsauth.EnrichConsumer("acme", "home"), FilterSubject: "enrich.acme.lab.*", AckPolicy: jetstream.AckExplicitPolicy},
	} {
		if refusedJS(t, func(ctx context.Context) error {
			_, err := w1.jetStream(t).CreateOrUpdateConsumer(ctx, relay.StreamEnrich, cfg)
			return err
		}) == nil {
			t.Errorf("w1 made the consumer %q for the lab's jobs", cfg.Durable)
		}
	}
}

// refusedJS returns the error of a call that should get no answer.
func refusedJS(t *testing.T, call func(context.Context) error) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	return call(ctx)
}

func TestRelayOwnsTheStreams(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	// Once more, which updates what's there.
	if err := relay.EnsureStreams(t.Context(), p.relayJS, 1); err != nil {
		t.Errorf("the relay can't update its streams: %v", err)
	}
	info, err := p.relayJS.AccountInfo(t.Context())
	if want := len(relay.Streams(1)) + 1; err != nil || info.Streams != want { // and the bucket's
		t.Errorf("the relay sees the account as %+v, with the error %v, want %d streams", info, err, want)
	}
	for _, subject := range []string{
		wire.EventSubject("acme", "device.new"), wire.IndexSubject("acme", "dev1"),
		wire.EnrichSubject("acme", "home", "dev1"), wire.EyeConfigSubject("acme", "east"),
	} {
		if _, err := p.relayJS.Publish(t.Context(), subject, []byte("x")); err != nil {
			t.Errorf("the relay can't publish on %s: %v", subject, err)
		}
	}
	// The names in permissions.go are written out, so check them against the streams.
	for _, cfg := range relay.Streams(1) {
		if !slices.Contains([]string{"EVT", "ENRICH", "HB", "IDX", "OBS", "RESULTS"}, cfg.Name) {
			t.Errorf("the relay has a stream %s that its permissions don't mention", cfg.Name)
		}
	}
	if natsauth.EyeConfigStream != "KV_eye-config" {
		t.Errorf("the stream of eye configs is called %s", natsauth.EyeConfigStream)
	}
}

// TestConfigsStayPrivate has an eye go after another's config in every way that the client
// library offers.
func TestConfigsStayPrivate(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	p.configure(t, "east", "for east")
	p.configure(t, "west", "for west")
	east := p.eye(t, "hq", "east")
	js := east.jetStream(t)
	westConsumer := natsauth.EyeConfigConsumer("acme", "west")

	attempts := map[string]func(context.Context) error{
		"opening the bucket": func(ctx context.Context) error {
			_, err := js.KeyValue(ctx, wire.EyeConfigBucket)
			return err
		},
		"looking up the stream": func(ctx context.Context) error {
			_, err := js.Stream(ctx, natsauth.EyeConfigStream)
			return err
		},
		"looking up the consumer": func(ctx context.Context) error {
			_, err := js.Consumer(ctx, natsauth.EyeConfigStream, westConsumer)
			return err
		},
		"looking up its own consumer": func(ctx context.Context) error {
			_, err := js.Consumer(ctx, natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", "east"))
			return err
		},
		"a consumer of its own": func(ctx context.Context) error { return createConfigConsumer(ctx, js, "acme", "west") },
		"its own consumer, for another's config": func(ctx context.Context) error {
			_, err := js.CreateOrUpdateConsumer(ctx, natsauth.EyeConfigStream, jetstream.ConsumerConfig{
				Durable: natsauth.EyeConfigConsumer("acme", "east"), FilterSubject: "$KV.eye-config.acme.west",
				AckPolicy: jetstream.AckExplicitPolicy,
			})
			return err
		},
		"an ordered consumer": func(ctx context.Context) error {
			consumer, err := js.OrderedConsumer(ctx, natsauth.EyeConfigStream, jetstream.OrderedConsumerConfig{})
			if err != nil {
				return err
			}
			_, err = consumer.Next(jetstream.FetchMaxWait(200 * time.Millisecond))
			return err
		},
		"direct get": func(ctx context.Context) error {
			_, err := east.RequestWithContext(ctx, "$JS.API.DIRECT.GET.KV_eye-config.$KV.eye-config.acme.west", nil)
			return err
		},
		"message get": func(ctx context.Context) error {
			_, err := east.RequestWithContext(ctx, "$JS.API.STREAM.MSG.GET.KV_eye-config",
				[]byte(`{"last_by_subj":"$KV.eye-config.acme.west"}`))
			return err
		},
		"the next message": func(ctx context.Context) error {
			_, err := east.RequestWithContext(ctx, "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config."+westConsumer, nil)
			return err
		},
	}
	for name, try := range attempts {
		if refusedJS(t, try) == nil {
			t.Errorf("east read west's config: %s", name)
		}
	}
	// None of that has moved west's consumer.
	west := p.eye(t, "hq", "west")
	if msg := fetchOne(t, west.pull(t, natsauth.EyeConfigStream, westConsumer)); string(msg.Data) != "for west" {
		t.Errorf("west got %q", msg.Data)
	}
}

// TestNobodyReadsAnothersInbox has everyone listen in on a reply to the api.
func TestNobodyReadsAnothersInbox(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	others := []*client{p.eye(t, "hq", "west"), p.worker(t, "w1", "home"), p.relay, p.service(t, Ingest)}
	var ears []*nats.Subscription
	for _, c := range others {
		for _, subject := range []string{">", "_INBOX.>", natsauth.InboxPrefix(p.api.nkey) + ".>"} {
			sub, err := c.SubscribeSync(subject)
			if err != nil {
				t.Fatal(err)
			}
			if !c.refusedSubscription(t, subject, "") {
				t.Errorf("%s may subscribe to %s", c.name, subject)
			}
			ears = append(ears, sub)
		}
	}
	east := p.eye(t, "hq", "east")
	if _, err := east.Subscribe(natsauth.EyeSubject("cmd.acme.east"), func(msg *nats.Msg) { _ = msg.Respond([]byte("secret")) }); err != nil {
		t.Fatal(err)
	}
	if err := east.Flush(); err != nil {
		t.Fatal(err)
	}
	if msg, err := p.api.Request("cmd.acme.east", nil, 10*time.Second); err != nil || string(msg.Data) != "secret" {
		t.Fatalf("the api got %v, and the error %v", msg, err)
	}
	for _, sub := range ears {
		if n, _, _ := sub.Pending(); n > 0 {
			t.Errorf("someone read %d messages on %s", n, sub.Subject)
		}
	}
}

// TestAPICantPublishConfigs has the api try to get around its permissions with the one kind
// of consumer that it may create.
func TestAPICantPublishConfigs(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	p.configure(t, "east", "for east")
	p.configure(t, "west", "for west")
	const west = "$KV.eye-config.acme.west"
	type request struct {
		Stream string         `json:"stream_name"`
		Config map[string]any `json:"config"`
	}
	for name, config := range map[string]map[string]any{
		"delivering into the bucket": {"filter_subject": "$KV.eye-config.acme.east", "deliver_subject": west},
		"another filter in the body": {"filter_subject": "$KV.eye-config.acme.west"},
		"no filter in the body":      {},
		"several filters":            {"filter_subjects": []string{"$KV.eye-config.acme.east", west}},
		"a wildcard":                 {"filter_subject": "$KV.eye-config.>"},
	} {
		config["name"], config["ack_policy"] = "probe", "none"
		body, err := json.Marshal(request{natsauth.EyeConfigStream, config})
		if err != nil {
			t.Fatal(err)
		}
		msg, err := p.api.Request("$JS.API.CONSUMER.CREATE.KV_eye-config.probe.$KV.eye-config.acme.east", body, 10*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var answer struct {
			Error *jetstream.APIError `json:"error"`
		}
		if err := json.Unmarshal(msg.Data, &answer); err != nil {
			t.Fatal(err)
		}
		if answer.Error == nil {
			t.Errorf("%s: the server took it: %s", name, msg.Data)
		}
	}
	if got := p.config(t, "west"); string(got.Data) != "for west" {
		t.Errorf("west's config is now %q", got.Data)
	}
}

// TestAimedReplies is about something NATS doesn't check: a client can name any subject for the answer
// to its request, and the server then writes there on its behalf. Everybody out there tries that with
// everything they may ask for, and aims at everything there is. No answer may get anywhere but
// into an inbox whose name is known.
//
// For the subjects in the account of eyes, and in that of workers, this depends on a rule of the
// server's, and nothing else: it doesn't take a subject that starts with "$JS." for an answer. If this
// fails after an update of NATS, don't use that version.
func TestAimedReplies(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	p.configure(t, "east", "for east")
	p.configure(t, "west", "for west")

	// Whoever could be hit. In the central account, that's anybody on any subject.
	var mu sync.Mutex
	hits := map[string][]string{}
	hear := func(who string) nats.MsgHandler {
		return func(m *nats.Msg) {
			mu.Lock()
			defer mu.Unlock()
			// A message from a stream says where it was in there, not where it was sent to.
			where := m.Sub.Subject
			if where == ">" {
				if where = m.Subject; strings.HasPrefix(m.Reply, "$JS.ACK.") {
					return // on its way out, by a one-time subject
				}
			}
			hits[where] = append(hits[where], who)
		}
	}
	listen := func(c *client, subject string) {
		t.Helper()
		if _, err := c.Subscribe(subject, hear(c.name)); err != nil {
			t.Fatal(err)
		}
		if got := c.lastRefusal(t); got != "" {
			t.Fatalf("%s: %s", c.name, got)
		}
	}
	west, w2 := p.eye(t, "hq", "west"), p.worker(t, "w2", "home")
	listen(west, natsauth.EyeSubject("cmd.acme.west"))
	listen(west, natsauth.InboxPrefix(west.nkey)+".>")
	listen(w2, natsauth.InboxPrefix(w2.nkey)+".>")
	centre := []string{
		"obs.acme.hq.west.snapshot", "obs.acme.hq.west.passive", "hb.acme.west", "cmd.acme.west", "results.acme.home.w2",
		"evt.acme.device.new", "enrich.acme.home.device", "idx.acme.device", "$KV.eye-config.acme.west", "anything", "_INBOX.x",
	}
	admin := p.bus.admin(t)
	listen(admin, ">")
	for _, subject := range centre {
		listen(admin, subject)
	}
	refused := []string{ // and the server says so
		"$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=west", "$JS.ACK.KV_eye-config.acme=west.1.1.1.1.0", "$JS.API.STREAM.DELETE.OBS",
		"$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=home", "$JS.ACK.ENRICH.acme=home.1.1.1.1.0", "_R_.x",
	}
	for _, subject := range centre {
		refused = append(refused, natsauth.EyeSubject(subject), natsauth.WorkerSubject(subject))
	}

	type request struct{ what, subject, body string }
	requests := func(stream, consumer string, own ...request) []request {
		next, ack := "$JS.API.CONSUMER.MSG.NEXT."+stream+"."+consumer, "$JS.ACK."+stream+"."+consumer+".1.1.1.1700000000000000000.0"
		return append(own, request{"a fetch", next, "1"}, request{"a fetch that doesn't wait", next, `{"batch":5,"no_wait":true}`},
			request{"a bad fetch", next, `{"batch":"x"}`}, request{"an ack", ack, "+ACK"}, request{"an ack for the next one", ack, "+NXT"}, request{"a bad ack", ack, "x"})
	}
	asEye := requests("KV_eye-config", "acme=east",
		request{"an observation", natsauth.EyeSubject("obs.acme.hq.east.snapshot"), "x"}, request{"a heartbeat", natsauth.EyeSubject("hb.acme.east"), "x"})
	asWorker := requests("ENRICH", "acme=home", request{"a result", natsauth.WorkerSubject("results.acme.home.w1"), "x"})
	for _, attacker := range []struct {
		client   *client
		requests []request
	}{
		{p.eye(t, "hq", "east"), asEye}, {p.worker(t, "w1", "home"), asWorker},
		// Whoever has taken the keys of the enrollment endpoint.
		{p.forger(t, natsauth.Eyes, "anyeye", "org:*", "site:*", "eye:*", "eye:>", "org:acme", "eye:east", "eye:west"), asEye},
		{p.forger(t, natsauth.Workers, "anyworker", "org:*", "worker:*", "space:*", "org:acme", "space:home"), asWorker},
	} {
		c := attacker.client
		for _, request := range attacker.requests {
			send := func(target string, header nats.Header) {
				t.Helper()
				if err := c.PublishMsg(&nats.Msg{Subject: request.subject, Reply: target, Data: []byte(request.body), Header: header}); err != nil {
					t.Fatal(err)
				}
			}
			for _, target := range refused {
				send(target, nil)
				if got, want := c.lastRefusal(t), fmt.Sprintf("Permissions Violation for Publish with Reply of %q", target); got != want {
					t.Errorf("%s has the answer to %s sent to %s, and the server said %q", c.name, request.what, target, got)
				}
			}
			for _, target := range append(centre, "_INBOX."+west.nkey, "_INBOX."+w2.nkey, "_INBOX.*.x", "_INBOX.>") {
				send(target, nil)
				// The server also reports on a message's way through it, to wherever the message says.
				send("", nats.Header{"Nats-Trace-Dest": {target}})
				send("", nats.Header{"Nats-Trace-Dest": {target}, "Nats-Trace-Only": {"true"}})
			}
		}
	}
	time.Sleep(500 * time.Millisecond) // the server answers in its own time
	for _, c := range []*client{west, w2} {
		if err := c.FlushTimeout(10 * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(hits["obs.acme.hq.east.snapshot"]) == 0 || len(hits["results.acme.home.w1"]) == 0 {
		t.Error("not even the requests got through, so this tests nothing")
	}
	for subject, who := range hits {
		switch {
		case slices.Contains([]string{"obs.acme.hq.east.snapshot", "hb.acme.east", "results.acme.home.w1"}, subject):
		case strings.HasPrefix(subject, "$JS."), strings.HasPrefix(subject, "_R_."): // the requests, the server's own events, and answers on their way
		default:
			t.Errorf("an answer got to %v, on %s", slices.Compact(who), subject)
		}
	}
	for eye, want := range map[string]string{"east": "for east", "west": "for west"} {
		if got := p.config(t, eye); string(got.Data) != want {
			t.Errorf("%s's config is now %q", eye, got.Data)
		}
	}
}

// TestThePrefixIsWhatProtects is the counter-check: with other names for the subjects of eyes, an eye does
// hit its neighbor. So the accounts alone aren't enough, TestAimedReplies tests something, and nobody can
// take the prefix away because it looks odd.
func TestThePrefixIsWhatProtects(t *testing.T) {
	t.Parallel()
	const prefix = "$JS.eye."
	if !strings.HasPrefix(natsauth.EyeSubject("x"), prefix) {
		t.Fatalf("an eye's subjects don't start with %s any more", prefix)
	}
	for _, protected := range []bool{true, false} {
		name := func(subject string) string { return subject }
		if !protected {
			name = func(subject string) string { return strings.Replace(subject, prefix, "eye.", 1) }
		}
		b := startBusWith(t, name)
		js := b.admin(t).jetStream(t)
		if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
			t.Fatal(err)
		}
		east, west := b.eye(t, "hq", "east"), b.eye(t, "hq", "west")
		command := name(natsauth.EyeSubject("cmd.acme.west"))
		commands, err := west.SubscribeSync(command)
		if err != nil || west.lastRefusal(t) != "" {
			t.Fatalf("west can't take commands: %v, %v", err, west.LastError())
		}
		if err := east.PublishRequest(name(natsauth.EyeSubject("obs.acme.hq.east.gap")), command, nil); err != nil {
			t.Fatal(err)
		}
		if err := east.FlushTimeout(10 * time.Second); err != nil {
			t.Fatal(err)
		}
		wait := time.Second
		if !protected {
			wait = 10 * time.Second
		}
		if _, err := commands.NextMsg(wait); (err != nil) != protected {
			t.Errorf("with the prefix: %v. The neighbor got the answer: %v", protected, err == nil)
		}
	}
}

// TestHeartbeatsAreNeverAnswered is about the one subject that eyes send something to the centre on, and
// that isn't a service. Whatever subject the sender gives for an answer arrives there as it is. So nobody
// may answer, and that's up to the stream. JetStream does it for anything that's wrong with a message, and
// there are many ways to be wrong.
func TestHeartbeatsAreNeverAnswered(t *testing.T) {
	t.Parallel()
	wrong := []nats.Header{
		nil,
		{"Nats-Msg-Id": {"again"}}, {"Nats-Msg-Id": {"again"}}, // the second one is a duplicate
		{"Nats-Expected-Stream": {"OBS"}}, {"Nats-Expected-Last-Msg-Id": {"x"}},
		{"Nats-Expected-Last-Sequence": {"999"}}, {"Nats-Expected-Last-Sequence": {"x"}},
		{"Nats-Expected-Last-Subject-Sequence": {"999"}},
		{"Nats-Expected-Last-Subject-Sequence": {"999"}, "Nats-Expected-Last-Subject-Sequence-Subject": {"obs.>"}},
		{"Nats-Rollup": {"all"}}, {"Nats-Rollup": {"x"}}, {"Nats-TTL": {"1s"}}, {"Nats-TTL": {"x"}}, {"Nats-Incr": {"1"}},
		{"Nats-Batch-Id": {"b"}, "Nats-Batch-Sequence": {"1"}, "Nats-Batch-Commit": {"1"}}, {"Nats-Batch-Id": {strings.Repeat("b", 100)}},
		{"Nats-Schedule": {"@every 1s"}, "Nats-Schedule-Target": {"obs.acme.hq.west.gap"}}, {"Nats-Required-Api-Level": {"99"}},
	}
	for name, silent := range map[string]bool{"as it is": true, "if the stream confirmed what it gets": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := startPlant(t)
			if !silent {
				config := streamConfig(t, relay.StreamHeartbeats)
				config.NoAck = false
				if _, err := p.admin.UpdateStream(t.Context(), config); err != nil {
					t.Fatal(err)
				}
			}
			admin := p.bus.admin(t)
			targets := []string{"obs.acme.hq.west.gap", "evt.acme.device.new", "$KV.eye-config.acme.west", "anything"}
			for _, target := range targets[:2] { // as a batch, which the subject for the answer says
				targets = append(targets, target+".batch.10.ok.1.0.$FI", target+".batch.10.ok.1.2.$FI", target+".batch.10.ok.7.4.$FI")
			}
			var subs []*nats.Subscription
			for _, target := range targets {
				sub, err := admin.SubscribeSync(target)
				if err != nil {
					t.Fatal(err)
				}
				subs = append(subs, sub)
			}
			if err := admin.Flush(); err != nil {
				t.Fatal(err)
			}
			east := p.eye(t, "hq", "east")
			for _, target := range targets {
				for _, header := range wrong {
					if err := east.PublishMsg(&nats.Msg{Subject: natsauth.EyeSubject("hb.acme.east"), Reply: target, Header: header, Data: []byte("x")}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if got := east.lastRefusal(t); got != "" {
				t.Fatalf("the server refused some of them: %s", got)
			}
			// A good one, to see when the stream is through with the others.
			if err := east.Publish(natsauth.EyeSubject("hb.acme.east"), []byte("the last one")); err != nil {
				t.Fatal(err)
			}
			stream, err := p.admin.Stream(t.Context(), relay.StreamHeartbeats)
			if err != nil {
				t.Fatal(err)
			}
			for started := time.Now(); ; time.Sleep(10 * time.Millisecond) {
				if m, err := stream.GetLastMsgForSubject(t.Context(), "hb.acme.east"); err == nil && string(m.Data) == "the last one" {
					break
				} else if time.Since(started) > 20*time.Second {
					t.Fatalf("the stream hasn't got the last one: %v", err)
				}
			}
			if err := admin.FlushTimeout(10 * time.Second); err != nil {
				t.Fatal(err)
			}
			answers := 0
			for _, sub := range subs {
				n, _, err := sub.Pending()
				if err != nil {
					t.Fatal(err)
				}
				answers += n
			}
			switch {
			case silent && answers > 0:
				t.Errorf("an eye had %d answers sent to subjects of its choice in the central account", answers)
			case !silent && answers == 0:
				t.Error("nothing was answered then either, so this tests nothing")
			}
			t.Logf("%d answers", answers)
		})
	}
}

// streamConfig returns how the relay sets a stream up.
func streamConfig(t *testing.T, name string) jetstream.StreamConfig {
	t.Helper()
	for _, config := range relay.Streams(1) {
		if config.Name == name {
			return config
		}
	}
	t.Fatalf("there's no stream %s", name)
	return jetstream.StreamConfig{}
}

// TestInboxes is about the one thing that's left: eyes share an account, so an eye that knows the name
// of another one's inbox can have an answer put there. The name has a random part, which isn't in
// anything that an eye gets to see.
//
// Without it, nothing arrives. With it, the client library drops what nobody asked for. The exception is
// a message whose own subject isn't the inbox's, such as a config, while there's a single request
// waiting. The library takes that for the answer. It's never one that looks like a confirmation, so
// the request fails, and trying again helps.
func TestInboxes(t *testing.T) {
	t.Parallel()
	for name, known := range map[string]bool{"guessed": false, "known": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := startPlant(t)
			p.configure(t, "east", "for east")
			p.configure(t, "west", "for west")
			east, west := p.eye(t, "hq", "east"), p.eye(t, "hq", "west")
			inbox := west.NewRespInbox() // the next answer would go there
			inbox = inbox[:strings.LastIndex(inbox, ".")]
			if !known {
				inbox = natsauth.InboxPrefix(west.nkey) + ".AAAAAAAAAAAAAAAAAAAAAA"
			}
			done := make(chan struct{})
			var flood sync.WaitGroup
			defer flood.Wait()
			defer close(done)
			flood.Go(func() {
				for n := 0; ; n++ {
					select {
					case <-done:
						return
					default:
					}
					for _, target := range []string{inbox + ".x", inbox + "." + strconv.Itoa(n), inbox} {
						_ = east.PublishRequest(natsauth.EyeSubject("obs.acme.hq.east.gap"), target, nil)
						_ = east.PublishRequest("$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=east", target, []byte("1"))
					}
					if n%20 == 0 {
						_, _ = p.relayJS.PublishAsync(wire.EyeConfigSubject("acme", "east"), []byte("for east"))
					}
					_ = east.Flush()
				}
			})

			js := west.jetStream(t)
			last, failed := uint64(0), 0
			for n := 0; n < 200; {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				ack, err := js.Publish(ctx, natsauth.EyeSubject("obs.acme.hq.west.gap"), nil)
				cancel()
				if err != nil {
					if failed++; failed > 1000 {
						t.Fatalf("west doesn't get anything through any more: %v", err)
					}
					continue
				}
				if ack.Stream != "OBS" || ack.Sequence <= last {
					t.Fatalf("west got a confirmation that isn't for its message: %+v", ack)
				}
				last = ack.Sequence
				n++
			}
			if !known && failed > 0 {
				t.Errorf("%d of west's requests failed", failed)
			}
			msg := fetchOne(t, west.pull(t, natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", "west")))
			if string(msg.Data) != "for west" {
				t.Errorf("west got the config %q", msg.Data)
			}
		})
	}
}

// TestOuterAccountsAreBare checks that eyes and workers have nothing in their accounts that could
// answer under "$JS.", and that nothing gets in or out but what's written down here.
func TestOuterAccountsAreBare(t *testing.T) {
	t.Parallel()
	b := startBus(t)
	for kind, id := range map[natsauth.Kind]string{natsauth.Eyes: b.accounts.Eyes, natsauth.Workers: b.accounts.Workers} {
		account, err := b.srv.LookupAccount(id)
		if err != nil {
			t.Fatal(err)
		}
		if account.JetStreamEnabled() {
			t.Errorf("%ss can have streams of their own", kind)
		}
	}
	central, eyes, workers := Accounts(b.accounts)
	names := func(a natsauth.Account) (out, in []string) {
		for _, e := range a.Exports {
			out = append(out, e.Type.String()+" "+string(e.Subject))
		}
		for _, i := range a.Imports {
			in = append(in, i.Type.String()+" "+string(i.Subject)+" as "+string(i.LocalSubject))
		}
		slices.Sort(out)
		slices.Sort(in)
		return out, in
	}
	for _, tt := range []struct {
		account natsauth.Account
		out, in []string
	}{
		{central, []string{
			"service $JS.ACK.ENRICH.>", "service $JS.ACK.KV_eye-config.>", "service $JS.API.CONSUMER.MSG.NEXT.ENRICH.*",
			"service $JS.API.CONSUMER.MSG.NEXT.KV_eye-config.*", "service obs.*.*.*.*", "service results.*.*.*",
		}, []string{"service $JS.eye.cmd.*.* as cmd.$1.$2", "stream $JS.eye.hb.*.* as hb.$1.$2"}},
		{eyes, []string{"service $JS.eye.cmd.*.*", "stream $JS.eye.hb.*.*"}, []string{
			"service $JS.ACK.KV_eye-config.> as $JS.ACK.KV_eye-config.>",
			"service $JS.API.CONSUMER.MSG.NEXT.KV_eye-config.* as $JS.API.CONSUMER.MSG.NEXT.KV_eye-config.$1",
			"service obs.*.*.*.* as $JS.eye.obs.$1.$2.$3.$4",
		}},
		{workers, nil, []string{
			"service $JS.ACK.ENRICH.> as $JS.ACK.ENRICH.>", "service $JS.API.CONSUMER.MSG.NEXT.ENRICH.* as $JS.API.CONSUMER.MSG.NEXT.ENRICH.$1",
			"service results.*.*.* as $JS.worker.results.$1.$2.$3",
		}},
	} {
		out, in := names(tt.account)
		if !slices.Equal(out, tt.out) || !slices.Equal(in, tt.in) {
			t.Errorf("the account %s offers %q and uses %q, want %q and %q", tt.account.Name, out, in, tt.out, tt.in)
		}
	}
}

// TestTemplatesTakeTheRealIDs checks two things that the server does with tags: it leaves their
// case alone, and it copes with as many as a worker can have.
func TestTemplatesTakeTheRealIDs(t *testing.T) {
	t.Parallel()
	b := startBus(t)
	east := b.eye(t, "HQ_1", "East-1")
	for subject, may := range map[string]bool{"obs.acme.HQ_1.East-1.gap": true, "obs.acme.hq_1.east-1.gap": false} {
		subject := natsauth.EyeSubject(subject)
		if err := east.Publish(subject, nil); err != nil {
			t.Fatal(err)
		}
		if got := !east.refusedPublish(t, subject); got != may {
			t.Errorf("East-1 publishes on %s: allowed is %v, want %v", subject, got, may)
		}
	}

	spaces := make([]string, MaxSpaces)
	for i := range spaces {
		spaces[i] = fmt.Sprintf("%064d", i)
	}
	busy := b.worker(t, "busy", spaces...)
	for _, space := range []string{spaces[0], spaces[MaxSpaces-1]} {
		subject := natsauth.WorkerSubject("results.acme." + space + ".busy")
		if err := busy.Publish(subject, nil); err != nil {
			t.Fatal(err)
		}
		if busy.refusedPublish(t, subject) {
			t.Errorf("a worker with %d address spaces may not publish on %s", MaxSpaces, subject)
		}
	}
	if _, err := Worker("acme", "busy", busy.nkey, append(spaces, "more")); err == nil {
		t.Error("a worker got more address spaces than it may have")
	}
}

// While the role results is down, a worker with as many address spaces as it can have sends results for all
// of them, as large as they can be, until nothing more is taken. There's still room for another one's.
func TestOneWorkerDoesNotFillTheResults(t *testing.T) {
	t.Parallel()
	p := startPlant(t)
	spaces := make([]string, MaxSpaces)
	for i := range spaces {
		spaces[i] = fmt.Sprintf("space%d", i)
	}
	busy, other := p.worker(t, "busy", spaces...), p.worker(t, "other", spaces...)
	// send publishes the largest that the server takes, with its headers.
	send := func(c *client, space string, n int) error {
		m := nats.NewMsg(natsauth.WorkerSubject("results.acme." + space + "." + c.name))
		m.Header.Set(nats.MsgIdHdr, fmt.Sprintf("%s-%s-%d", c.name, space, n))
		m.Data = make([]byte, int(c.MaxPayload())-200) // the rest is for the headers
		_, err := c.jetStream(t).PublishMsg(t.Context(), m, jetstream.WithRetryAttempts(0))
		return err
	}
	taken := 0
	for _, space := range spaces {
		var err error
		for n := 0; err == nil; n++ {
			if err = send(busy, space, n); err == nil {
				taken++
			}
		}
		if text := err.Error(); !strings.Contains(text, "maximum messages per subject exceeded") {
			t.Fatalf("after %d results, the server says %v", taken, err)
		}
	}
	stream, err := p.admin.Stream(t.Context(), relay.StreamResults)
	if err != nil {
		t.Fatal(err)
	}
	info := stream.CachedInfo()
	t.Logf("%d results of one worker take up %d of %d MiB", taken, info.State.Bytes>>20, info.Config.MaxBytes>>20)
	if info.State.Bytes > uint64(info.Config.MaxBytes)*11/20 { //nolint:gosec // not negative
		t.Error("that's more than half of the stream")
	}
	if err := send(other, spaces[0], 0); err != nil {
		t.Errorf("another worker's result isn't taken: %v", err)
	}
}

// TestLimits checks that the server enforces what the template says.
func TestLimits(t *testing.T) {
	t.Parallel()
	b := startBus(t)
	east := b.eye(t, "hq", "east")
	if got := east.MaxPayload(); got != maxPayload {
		t.Errorf("an eye may send %d bytes, want %d", got, maxPayload)
	}
	for range maxSubscriptions {
		if _, err := east.SubscribeSync(east.NewInbox()); err != nil {
			t.Fatal(err)
		}
	}
	if got := east.lastRefusal(t); got != "" {
		t.Errorf("the server objected: %s", got)
	}
	if _, err := east.SubscribeSync(east.NewInbox()); err != nil {
		t.Fatal(err)
	}
	if got := east.lastRefusal(t); !strings.Contains(strings.ToLower(got), "maximum subscriptions") {
		t.Errorf("one subscription too many got the answer %q", got)
	}
}

func TestBadIDs(t *testing.T) {
	t.Parallel()
	user, account := public(t, newKey(t, nkeys.CreateUser)), public(t, newKey(t, nkeys.CreateAccount))
	for _, bad := range []string{"", "*", ">", "a.b", "a b", "a=b"} {
		for what, err := range map[string]error{
			"eye's organization":     second(Eye(bad, "hq", "east", user)),
			"eye's site":             second(Eye("acme", bad, "east", user)),
			"eye":                    second(Eye("acme", "hq", bad, user)),
			"eye's nkey":             second(Eye("acme", "hq", "east", bad)),
			"worker's organization":  second(Worker(bad, "w1", user, []string{"home"})),
			"worker":                 second(Worker("acme", bad, user, []string{"home"})),
			"worker's address space": second(Worker("acme", "w1", user, []string{"home", bad})),
			"worker's nkey":          second(Worker("acme", "w1", bad, []string{"home"})),
			"service's nkey":         second(Service(bad, Relay)),
			"service":                second(Service(user, Relay, bad)),
			"updater's nkey":         second(AccountUpdater(bad)),
		} {
			if err == nil {
				t.Errorf("%q was taken for the %s", bad, what)
			}
		}
	}
	if _, err := Eye("acme", "hq", "east", account); err == nil {
		t.Error("an account's key was taken for a user's")
	}
	if _, err := Service(user); err == nil {
		t.Error("a process that runs nothing got permissions")
	}
}

func second[T any](_ T, err error) error { return err }

// TestServiceUnion checks that a process that runs several services may do what each of
// them may, and nothing else.
func TestServiceUnion(t *testing.T) {
	t.Parallel()
	user := public(t, newKey(t, nkeys.CreateUser))
	all, err := Service(user, Services()...)
	if err != nil {
		t.Fatal(err)
	}
	var pub, sub []string
	for _, service := range Services() {
		g, err := Service(user, service)
		if err != nil {
			t.Fatal(err)
		}
		pub, sub = append(pub, g.Pub.Allow...), append(sub, g.Sub.Allow...)
	}
	for what, lists := range map[string][2][]string{"publish": {all.Pub.Allow, pub}, "subscribe": {all.Sub.Allow, sub}} {
		slices.Sort(lists[1])
		if want := slices.Compact(lists[1]); !slices.Equal(lists[0], want) {
			t.Errorf("together, they may %s %v, want %v", what, lists[0], want)
		}
	}
}

// TestAccountUpdater hands the server a new version of the application account.
func TestAccountUpdater(t *testing.T) {
	t.Parallel()
	b := startBus(t)
	user := newKey(t, nkeys.CreateUser)
	g, err := AccountUpdater(public(t, user))
	if err != nil {
		t.Fatal(err)
	}
	c := b.login(t, "updater", user, Grant{UserPermissionLimits: g}, b.system, b.sysKey)
	// This server's resolver keeps accounts in memory, and doesn't take updates. What counts
	// here is that the request is let through.
	if _, err := c.Request("$SYS.REQ.CLAIMS.UPDATE", []byte("x"), 300*time.Millisecond); err != nil &&
		!errors.Is(err, nats.ErrNoResponders) && !errors.Is(err, nats.ErrTimeout) {
		t.Fatal(err)
	}
	if got := c.lastRefusal(t); strings.Contains(got, "Violation") {
		t.Errorf("the updater may not update: %s", got)
	}
	for _, subject := range []string{"$SYS.REQ.CLAIMS.DELETE", "$SYS.REQ.CLAIMS.LIST", "$SYS.REQ.SERVER.PING", "$SYS.REQ.ACCOUNT.x.CLAIMS.LOOKUP"} {
		if err := c.Publish(subject, nil); err != nil {
			t.Fatal(err)
		}
		if !c.refusedPublish(t, subject) {
			t.Errorf("the updater may publish on %s", subject)
		}
	}
	if _, err := c.SubscribeSync("$SYS.>"); err != nil {
		t.Fatal(err)
	}
	if !c.refusedSubscription(t, "$SYS.>", "") {
		t.Error("the updater may listen to the whole system account")
	}
}
