package permissions

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// An op is one thing that somebody could try, and everybody who may.
type op struct {
	subject string
	may     []string
}

func ops(who []string, subjects ...string) []op {
	var all []op
	for _, s := range subjects {
		all = append(all, op{s, who})
	}
	return all
}

var nobody []string

// TestMatrix has every identity try everything, and compares what the server allows with
// this list. It's written out in full, and shares nothing with the code that makes the
// permissions.
//
// The organization acme has the eyes east and west at the site hq, and north at the site
// lab. The worker w1 has the address space home, and w2 has lab and home2.
//
// Then there are two that the enrollment endpoint never wrote a JWT for. Somebody has taken its
// keys, and written the widest ones they allow: anyeye has the key for eyes, and anyworker the one
// for workers. This is all that those keys are worth.
func TestMatrix(t *testing.T) {
	t.Parallel()
	b := startBus(t)
	clients := []*client{
		b.eye(t, "hq", "east"), b.eye(t, "hq", "west"), b.eye(t, "lab", "north"),
		b.worker(t, "w1", "home"), b.worker(t, "w2", "lab", "home2"), b.worker(t, "idle"),
		b.forger(t, natsauth.Eyes, "anyeye", "org:*", "org:>", "org:acme", "org:other", "site:*", "site:>", "site:hq",
			"eye:*", "eye:>", "eye:east", "eye:west", "eye:north"),
		b.forger(t, natsauth.Workers, "anyworker", "org:*", "org:>", "org:acme", "org:other", "worker:*", "worker:>", "worker:w1",
			"space:*", "space:>", "space:home", "space:lab", "space:home2"),
	}
	for _, service := range Services() {
		clients = append(clients, b.service(t, service))
	}

	publishing := slices.Concat(
		// Observations and heartbeats.
		ops([]string{"east", "anyeye"}, "obs.acme.hq.east.snapshot", "obs.acme.hq.east.passive", "obs.acme.hq.east.gap", "hb.acme.east"),
		ops([]string{"west", "anyeye"}, "obs.acme.hq.west.snapshot", "hb.acme.west"),
		ops([]string{"north", "anyeye"}, "obs.acme.lab.north.snapshot", "hb.acme.north"),
		ops([]string{"anyeye"},
			"obs.acme.lab.east.snapshot", "obs.acme.hq.north.snapshot", // the right eye at the wrong site
			"obs.other.hq.east.snapshot", "hb.other.east", // or in another organization
			"hb.acme.east.x"),
		ops(nobody, "obs.acme.hq.east", "obs.acme.hq.east.other", "obs.acme.hq.east.snapshot.x", "hb.acme"),

		// Results.
		ops([]string{"w1", "anyworker"}, "results.acme.home.w1"),
		ops([]string{"w2", "anyworker"}, "results.acme.lab.w2", "results.acme.home2.w2"),
		ops([]string{"anyworker"}, "results.acme.lab.w1", "results.acme.home.w2", "results.other.home.w1", "results.acme.home.w1.x",
			"results.acme.home.idle"),
		ops(nobody, "results.acme.home", "results.acme"),

		// What the central services send.
		ops([]string{API, Ingest}, "cmd.acme.east", "cmd.acme.north"),
		ops([]string{Relay}, "$KV.eye-config.acme.east", "$KV.eye-config.acme.west", "$KV.eye-config.acme.north",
			"evt.acme.device.new", "enrich.acme.home.dev1", "enrich.acme.lab.dev2", "idx.acme.dev1"),

		// Inboxes. An answer goes out by the response permission, never by a standing one.
		ops(nobody, "_INBOX.x", "_INBOX.anyone.x.y"),

		// The JetStream API. The relay looks after the streams, and the consumers of all but
		// the eye configs. Nobody can read a stream directly, empty it or delete it.
		ops([]string{Relay}, "$JS.API.INFO"),
		ops(nobody, "$JS.API.STREAM.NAMES", "$JS.API.STREAM.LIST", "$JS.API.STREAM.CREATE.NEW", "$JS.API.STREAM.UPDATE.NEW",
			"$JS.API.META.LEADER.STEPDOWN", "$JS.API.ACCOUNT.PURGE.x", "$JS.API.SERVER.REMOVE",
			"$JS.other.API.INFO", "$JS.other.API.STREAM.CREATE.EVT"),
		streamOps("EVT", "notifier", []string{Notifier}),
		streamOps("IDX", "indexer", []string{Indexer}),
		streamOps("OBS", "ingest", []string{Ingest}),
		streamOps("RESULTS", "results", []string{Results}),
		streamOps("HB", "api", []string{API}),
		ops([]string{Notifier}, "$JS.API.CONSUMER.INFO.HB.notifier", "$JS.API.CONSUMER.MSG.NEXT.HB.notifier", "$JS.ACK.HB.notifier.1.1.1.1.0"),

		// Jobs. Workers get no consumer info, and can't create one.
		ops([]string{"w1", "anyworker"}, "$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=home", "$JS.ACK.ENRICH.acme=home.1.1.1.1.0"),
		ops([]string{"w2", "anyworker"}, "$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=lab", "$JS.ACK.ENRICH.acme=lab.1.1.1.1.0",
			"$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=home2", "$JS.ACK.ENRICH.acme=home2.1.1.1.1.0"),
		managedBy([]string{Relay}, "ENRICH", "acme=home", "enrich.acme.home.*"),
		ops([]string{"anyworker"}, "$JS.API.CONSUMER.MSG.NEXT.ENRICH.other=home"),
		// A wildcard is one only if it's the whole of a token, so nobody can do this for all consumers.
		ops(nobody, "$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=unnamed", "$JS.API.CONSUMER.INFO.ENRICH.acme=home"),
		direct("ENRICH", "acme=home", "enrich.acme.home.dev1"),

		// Eye configs. The relay makes the bucket, and the api each eye's consumer.
		ops([]string{"east", "anyeye"}, "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=east", "$JS.ACK.KV_eye-config.acme=east.1.1.1.1.0"),
		ops([]string{"west", "anyeye"}, "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=west", "$JS.ACK.KV_eye-config.acme=west.1.1.1.1.0"),
		ops([]string{"north", "anyeye"}, "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=north"),
		ops([]string{Relay}, "$JS.API.STREAM.CREATE.KV_eye-config", "$JS.API.STREAM.UPDATE.KV_eye-config"),
		ops([]string{API}, "$JS.API.CONSUMER.CREATE.KV_eye-config.acme=east.$KV.eye-config.acme.east"),
		ops([]string{"anyeye"}, "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.other=east"),
		ops(nobody,
			// Without a filter in the subject, a consumer could be for every eye's config.
			"$JS.API.CONSUMER.CREATE.KV_eye-config", "$JS.API.CONSUMER.CREATE.KV_eye-config.acme=east",
			"$JS.API.CONSUMER.CREATE.KV_eye-config.all.$KV.eye-config.>",
			"$JS.API.CONSUMER.DURABLE.CREATE.KV_eye-config.acme=east",
			"$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=unnamed", "$JS.API.CONSUMER.INFO.KV_eye-config.acme=east"),
		direct("KV_eye-config", "acme=east", "$KV.eye-config.acme.east"),

		// The server's own, in this account.
		ops(nobody, "$SYS.REQ.CLAIMS.UPDATE", "$SYS.REQ.USER.INFO", "$SYS.REQ.SERVER.PING", "anything", "$KV.other.acme.east"),
	)
	subscribing := slices.Concat(
		ops([]string{"east", "anyeye"}, "cmd.acme.east"),
		ops([]string{"west", "anyeye"}, "cmd.acme.west"),
		ops([]string{"anyeye"}, "cmd.acme.*", "cmd.*.*"),
		// Everything else is read through consumers, whose messages arrive in the inbox.
		ops(nobody, "hb.*.*", "hb.acme.east", "hb.>", ">", "*.>", "cmd.>", "obs.>", "obs.acme.hq.east.snapshot", "results.>",
			"enrich.>", "enrich.acme.home.*", "evt.>", "idx.>", "$KV.>", "$KV.eye-config.>", "$KV.eye-config.acme.east",
			"_INBOX.>", "_INBOX.*", "_INBOX.*.>", "_INBOX.*.*", "$JS.>", "$JS.API.>", "$JS.ACK.>", "$JS.EVENT.>",
			"$SYS.>", "$SYS.REQ.USER.INFO"),
	)
	for _, c := range clients {
		publishing = append(publishing, op{"_INBOX." + c.nkey + ".x", nobody})
		subscribing = append(subscribing,
			op{"_INBOX." + c.nkey + ".>", []string{c.name}}, op{"_INBOX." + c.nkey + ".x", []string{c.name}},
			op{"_INBOX." + c.nkey, nobody})
	}

	// The admin sees what gets through to the central account, by its name there. That's a check on what
	// the server says it refuses, and on what the accounts have to do with each other.
	var mu sync.Mutex
	arrived := map[string][]string{}
	admin := b.admin(t)
	if _, err := admin.Subscribe(">", func(msg *nats.Msg) {
		if from := msg.Header.Get("Test-From"); from != "" {
			mu.Lock()
			defer mu.Unlock()
			arrived[msg.Subject] = append(arrived[msg.Subject], from)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if admin.refusedSubscription(t, ">", "") {
		t.Fatal("the admin can't see everything")
	}

	for _, c := range clients {
		// An eye or a worker has other names for subjects. The centre's are no use to it.
		names := func(op op) map[string]bool {
			return map[string]bool{op.subject: false, c.local(op.subject): slices.Contains(op.may, c.name)}
		}
		for _, op := range publishing {
			for subject, want := range names(op) {
				msg := &nats.Msg{Subject: subject, Header: nats.Header{"Test-From": {c.name}}}
				if err := c.PublishMsg(msg); err != nil {
					t.Fatal(err)
				}
				if got := !c.refusedPublish(t, subject); got != want {
					t.Errorf("%s publishes on %s: allowed is %v, want %v", c.name, subject, got, want)
				}
			}
		}
		for _, op := range subscribing {
			for subject, want := range names(op) {
				for _, queue := range []string{"", "group"} {
					sub, err := c.QueueSubscribeSync(subject, queue)
					if err != nil {
						t.Fatal(err)
					}
					if got := !c.refusedSubscription(t, subject, queue); got != want {
						t.Errorf("%s subscribes to %s (queue %q): allowed is %v, want %v", c.name, subject, queue, got, want)
					}
					_ = sub.Unsubscribe()
				}
			}
		}
	}

	if err := admin.FlushTimeout(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the callback runs on its own goroutine
	mu.Lock()
	defer mu.Unlock()
	// The keys allow these to be published, but no account takes them from another.
	stuck := []string{"hb.acme.east.x", "results.acme.home.w1.x"}
	for _, op := range publishing {
		got, want := slices.Sorted(slices.Values(arrived[op.subject])), slices.Sorted(slices.Values(op.may))
		if slices.Contains(stuck, op.subject) {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("on %s, messages arrived from %v, want %v", op.subject, got, want)
		}
	}
}

// streamOps is for a stream with one consumer, which the relay looks after and one service
// reads.
func streamOps(stream, consumer string, reader []string) []op {
	return slices.Concat(
		ops(reader,
			"$JS.API.CONSUMER.INFO."+stream+"."+consumer,
			"$JS.API.CONSUMER.MSG.NEXT."+stream+"."+consumer,
			"$JS.ACK."+stream+"."+consumer+".1.1.1.1.0"),
		ops(nobody, "$JS.API.CONSUMER.MSG.NEXT."+stream+".other", "$JS.ACK."+stream+".other.1.1.1.1.0"),
		managedBy([]string{Relay}, stream, consumer, "x"),
		direct(stream, consumer, "x"))
}

func managedBy(who []string, stream, consumer, filter string) []op {
	return ops(who,
		"$JS.API.STREAM.CREATE."+stream, "$JS.API.STREAM.UPDATE."+stream,
		"$JS.API.CONSUMER.CREATE."+stream+"."+consumer, "$JS.API.CONSUMER.CREATE."+stream+"."+consumer+"."+filter)
}

// direct is everything else there is in the API about a stream and its consumers. Nobody
// needs it.
func direct(stream, consumer, subject string) []op {
	return ops(nobody,
		"$JS.API.STREAM.INFO."+stream, "$JS.API.STREAM.DELETE."+stream, "$JS.API.STREAM.PURGE."+stream,
		"$JS.API.STREAM.MSG.GET."+stream, "$JS.API.STREAM.MSG.DELETE."+stream,
		"$JS.API.STREAM.SNAPSHOT."+stream, "$JS.API.STREAM.RESTORE."+stream,
		"$JS.API.STREAM.PEER.REMOVE."+stream, "$JS.API.STREAM.LEADER.STEPDOWN."+stream,
		"$JS.API.DIRECT.GET."+stream, "$JS.API.DIRECT.GET."+stream+"."+subject,
		"$JS.API.CONSUMER.NAMES."+stream, "$JS.API.CONSUMER.LIST."+stream,
		"$JS.API.CONSUMER.DELETE."+stream+"."+consumer, "$JS.API.CONSUMER.PAUSE."+stream+"."+consumer,
		"$JS.API.CONSUMER.RESET."+stream+"."+consumer, "$JS.API.CONSUMER.UNPIN."+stream+"."+consumer,
		"$JS.API.CONSUMER.LEADER.STEPDOWN."+stream+"."+consumer,
		"$JS.FC."+stream+"."+consumer+".x", "$JS.ACK."+stream)
}
