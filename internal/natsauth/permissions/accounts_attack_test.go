//go:build integration

// These come from the security review, where somebody else attacked the accounts. They share nothing
// with the tests next to them.
package permissions_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// Nothing an eye or a worker aims reaches a central stream, a bucket, a command subject, or a
// neighbour's inbox. The honest publish still works.
func TestIntegrationNothingCrossesTheAccounts(t *testing.T) {
	s := natstest.Start(t)
	admin := s.Admin(t)
	js, err := jetstream.New(admin)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	east := s.Eye(t, "acme", "hq", "east")
	worker := s.Worker(t, "acme", "w1", []string{"lab"})
	var mu sync.Mutex
	seen, arrived := map[string]int{}, 0
	// What the two send themselves, under the names that the centre has for it.
	own := map[string]bool{"obs.acme.hq.east.snapshot": true, "obs.acme.hq.east.passive": true, "hb.acme.east": true, "results.acme.lab.w1": true}
	for _, sub := range []string{"obs.>", "hb.>", "evt.>", "enrich.>", "idx.>", "results.>", "cmd.>", "$KV.eye-config.>"} {
		if _, err := admin.Subscribe(sub, func(m *nats.Msg) {
			mu.Lock()
			defer mu.Unlock()
			if own[m.Subject] {
				arrived++
			} else {
				seen[m.Subject]++
			}
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := admin.Flush(); err != nil {
		t.Fatal(err)
	}
	west := s.Eye(t, "acme", "hq", "west")
	inbox := west.NewInbox()
	wsub, err := west.SubscribeSync(inbox + ".*")
	if err != nil {
		t.Fatal(err)
	}
	if err := west.Flush(); err != nil {
		t.Fatal(err)
	}
	targets := []string{
		"obs.acme.hq.west.snapshot", "hb.acme.west", "cmd.acme.west", "evt.acme.device.new",
		"enrich.acme.lab.d1", "idx.acme.d1", "results.acme.lab.w1", "$KV.eye-config.acme.west", "_INBOX.neighbour.aimed",
		inbox[:strings.LastIndex(inbox, ".")] + ".guessed.aimed", natsauth.EyeSubject("cmd.acme.west"), natsauth.EyeSubject("obs.acme.hq.west.snapshot"),
	}
	ask := func(from *nats.Conn, requests []string) {
		for _, subject := range requests {
			for _, target := range targets {
				// Apart, because the server refuses the whole message for a trace that isn't allowed.
				_ = from.PublishRequest(subject, target, []byte("aimed"))
				_ = from.PublishMsg(&nats.Msg{Subject: subject, Data: []byte("aimed"), Header: nats.Header{"Nats-Trace-Dest": {target}}})
				_ = from.Publish(target, []byte("direct"))
			}
		}
	}
	ask(east, []string{natsauth.EyeSubject("obs.acme.hq.east.snapshot"), "$JS.API.CONSUMER.MSG.NEXT.KV_eye-config.acme=east", natsauth.EyeSubject("hb.acme.east"), "echo"})
	ask(worker, []string{natsauth.WorkerSubject("results.acme.lab.w1"), "$JS.API.CONSUMER.MSG.NEXT.ENRICH.acme=lab", "echo"})
	_ = east.Flush()
	_ = worker.Flush()
	time.Sleep(time.Second)
	mu.Lock()
	if arrived < 3*len(targets)/2 {
		t.Errorf("only %d of the requests arrived, so this tests nothing", arrived)
	}
	for sub, n := range seen {
		if n > 0 {
			t.Errorf("something aimed reached %s: %d times", sub, n)
		}
	}
	mu.Unlock()
	got := 0
	for {
		if _, err := wsub.NextMsg(100 * time.Millisecond); err != nil {
			break
		}
		got++
	}
	if got > 0 {
		t.Errorf("a neighbour's inbox got %d aimed messages", got)
	}
	reply, err := east.Request(natsauth.EyeSubject("obs.acme.hq.east.passive"), []byte("x"), 5*time.Second)
	if err != nil || !strings.Contains(string(reply.Data), `"stream":"OBS"`) {
		t.Errorf("east can't publish its own observation: %v %q", err, reply.Data)
	}
}

// A JWT forged with a stolen eye or worker signing key, asking for everything, is refused at connect.
func TestIntegrationForgedKeysAreRefused(t *testing.T) {
	s := natstest.Start(t)
	for _, kind := range []natsauth.Kind{natsauth.Eyes, natsauth.Workers} {
		user, nkey := natstest.NewUser(t)
		token := s.Forge(t, kind, nkey, func(c *jwt.UserClaims) {
			c.Pub.Allow, c.Sub.Allow = []string{">"}, []string{">"}
		})
		if nc, err := nats.Connect(s.URL(), natstest.Login(user, nkey, token)...); err == nil {
			nc.Close()
			t.Errorf("a forged all-powerful %s JWT was let in", kind)
		}
	}
}
