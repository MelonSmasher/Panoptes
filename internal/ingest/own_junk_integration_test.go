//go:build integration

package ingest

import (
	"context"
	"log/slog"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// An eye pays for all that it sends, whether that's an observation or not. It doesn't pay for what
// the server answers to others, wherever they want the answer: eyes have an account of their own, so
// it never gets into the stream.
func TestIntegrationAnEyePaysForItsJunkButNotForAnswers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	// The clock would forget the charges for what the bus has settled. It leaves that to whoever has this lock.
	conn, err := w.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Exec(t.Context(), "SELECT pg_advisory_lock($1)", timerLock); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Conn().Close(context.Background()) }() // the lock goes with the session

	srv := natstest.Start(t)
	relays, err := jetstream.New(srv.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), relays, 1); err != nil {
		t.Fatal(err)
	}
	i, err := New(w.pool, srv.Service(t, permissions.Ingest), Config{}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- i.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	central := srv.Admin(t)
	all, err := jetstream.New(central)
	if err != nil {
		t.Fatal(err)
	}
	paid := func(eye string) []string {
		return w.query(t, `SELECT seq AS a FROM eye_charges WHERE eye_id = $1 ORDER BY seq`, eye)
	}
	// settled waits until ingest is done with all that's in the stream, and returns how many messages that is.
	settled := func(atLeast uint64) uint64 {
		t.Helper()
		for since := time.Now(); time.Since(since) < time.Minute; time.Sleep(50 * time.Millisecond) {
			stream, err := all.Stream(t.Context(), relay.StreamObservations)
			if err != nil {
				t.Fatal(err)
			}
			c, err := all.Consumer(t.Context(), relay.StreamObservations, relay.ConsumerIngest)
			if err != nil {
				continue // it isn't there yet
			}
			if last := stream.CachedInfo().State.LastSeq; last >= atLeast && c.CachedInfo().AckFloor.Stream == last {
				return last
			}
		}
		t.Fatalf("ingest isn't done with %d messages after a minute", atLeast)
		return 0
	}
	// aim sends an observation of west's, and wants the server's answer to go to this subject.
	aim := func(nc *nats.Conn, subject, answer string) {
		t.Helper()
		data := encode(t, from("west", w.arp(w.at(1), macB, "192.0.2.11")))
		if err := nc.PublishMsg(&nats.Msg{Subject: subject, Reply: answer, Data: data}); err != nil {
			t.Fatal(err)
		}
		if err := nc.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	const eastern, western = "obs.acme.hq.east.passive", "obs.acme.hq.west.passive"

	east, err := jetstream.New(srv.Eye(t, "acme", "hq", "east"))
	if err != nil {
		t.Fatal(err)
	}
	var sent []string
	send := func(data []byte) {
		t.Helper()
		ack, err := east.Publish(t.Context(), natsauth.EyeSubject(eastern), data)
		if err != nil {
			t.Fatal(err)
		}
		sent = append(sent, strconv.FormatUint(ack.Sequence, 10))
	}
	for n := range 5 {
		send(encode(t, w.arp(w.at(float64(n)), macA, "192.0.2.10")))
	}
	send([]byte("not an observation"))
	total := settled(6)
	if got := paid("east"); !slices.Equal(got, sent) {
		t.Errorf("east sent the messages %v, the last of which is junk, and paid for %v", sent, got)
	}
	if total != 6 {
		t.Errorf("east sent 6 messages, and the stream has %d", total)
	}

	west := srv.Eye(t, "acme", "hq", "west")
	aim(west, natsauth.EyeSubject(western), eastern)
	total = settled(7)
	if got := paid("west"); len(got) != 1 {
		t.Errorf("west sent one message, and paid for %v", got)
	}
	if got := paid("east"); !slices.Equal(got, sent) || total != 7 {
		t.Errorf("east sent %v, and paid for %v once west had aimed an answer at it; the stream has %d messages, want 7", sent, got, total)
	}

	// The same from the account that has the stream does reach it, and east pays. So the above would have noticed.
	aim(central, western, eastern)
	total = settled(9)
	if got, want := paid("east"), append(sent, "9"); !slices.Equal(got, want) || total != 9 {
		t.Errorf("an answer aimed from the central account: east paid for %v, want %v; the stream has %d messages, want 9", got, want, total)
	}
}
