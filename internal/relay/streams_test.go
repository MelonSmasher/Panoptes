package relay

import (
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

func ensured(t *testing.T) jetstream.JetStream {
	t.Helper()
	js := startNATS(t).jetStream(t)
	for range 2 { // creates them, then finds them as they should be
		if err := EnsureStreams(t.Context(), js, 1); err != nil {
			t.Fatal(err)
		}
	}
	return js
}

func publish(t *testing.T, js jetstream.JetStream, subject, id, data string) *jetstream.PubAck {
	t.Helper()
	ack, err := js.Publish(t.Context(), subject, []byte(data), jetstream.WithMsgID(id))
	if err != nil {
		t.Fatalf("publishing on %s: %v", subject, err)
	}
	return ack
}

// next fetches one message, or returns nil if there's none.
func next(t *testing.T, c jetstream.Consumer, wait time.Duration) jetstream.Msg {
	t.Helper()
	batch, err := c.Fetch(1, jetstream.FetchMaxWait(wait))
	if err != nil {
		t.Fatal(err)
	}
	msg := <-batch.Messages()
	if err := batch.Error(); err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestStreamsTakeTheirSubjects(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for subject, want := range map[string]string{
		"evt.acme.device.new":        StreamEvents,
		"evt.acme.dhcp.rogue_server": StreamEvents,
		"enrich.acme.lan.dev1":       StreamEnrich,
		"idx.acme.dev1":              StreamIndex,
		"obs.acme.hq.east.snapshot":  StreamObservations,
		"results.acme.lan.worker1":   StreamResults,
	} {
		if got := publish(t, js, subject, subject, "").Stream; got != want {
			t.Errorf("%s went to stream %s, want %s", subject, got, want)
		}
	}
}

func TestStreamsDropRepeats(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for _, subject := range []string{"evt.acme.device.new", "enrich.acme.lan.dev1", "idx.acme.dev1"} {
		if publish(t, js, subject, "same-id", "").Duplicate {
			t.Errorf("%s: the first message counts as a repeat", subject)
		}
		if !publish(t, js, subject, "same-id", "").Duplicate {
			t.Errorf("%s: a second message with the same ID doesn't count as a repeat", subject)
		}
	}
}

func TestRequestStreamsKeepTheNewestPerSubject(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for name, subject := range map[string]string{StreamEnrich: "enrich.acme.lan.dev1", StreamIndex: "idx.acme.dev1"} {
		for _, id := range []string{"1", "2", "3"} {
			publish(t, js, subject, id, "request "+id)
		}
		publish(t, js, subject+"x", "4", "another device")
		got, _ := messages(t, js, name)
		if len(got) != 2 || string(got[0].Data) != "request 3" || string(got[1].Data) != "another device" {
			t.Errorf("%s holds %d messages, want the newest one for each of the 2 devices", name, len(got))
		}
	}
	for _, id := range []string{"1", "2", "3"} {
		publish(t, js, "evt.acme.device.new", id, "")
	}
	if got, _ := messages(t, js, StreamEvents); len(got) != 3 {
		t.Errorf("%s holds %d messages, want all 3", StreamEvents, len(got))
	}
}

// Of heartbeats, there's only the newest of each eye, and both roles that want to hear them get it.
func TestTheNewestHeartbeats(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for _, subject := range []string{"hb.acme.east", "hb.acme.west", "hb.acme.east"} {
		if err := js.Conn().Publish(subject, []byte("from "+subject)); err != nil {
			t.Fatal(err)
		}
	}
	if err := js.Conn().Publish("hb.acme.east", []byte("the newest")); err != nil {
		t.Fatal(err)
	}
	if err := js.Conn().Flush(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // nobody confirms them
	for _, cfg := range HeartbeatConsumers() {
		c, err := js.Consumer(t.Context(), StreamHeartbeats, cfg.Durable)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for range 2 {
			if m := next(t, c, 10*time.Second); m != nil {
				got = append(got, string(m.Data()))
			}
		}
		want := []string{"from hb.acme.west", "the newest"}
		if cfg.Durable == ConsumerNotifier {
			want = []string{"", ""} // it only hears that there was one
		}
		if !slices.Equal(got, want) || next(t, c, 100*time.Millisecond) != nil {
			t.Errorf("%s hears %q and maybe more, want the newest of each eye", cfg.Durable, got)
		}
	}
}

// One worker can't take the room of the others. It hears about it, and tries again later.
func TestOneWorkerCantFillTheResults(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for n := range maxResults {
		publish(t, js, "results.acme.lan.w1", strconv.Itoa(n), "x")
	}
	if _, err := js.Publish(t.Context(), "results.acme.lan.w1", []byte("x")); err == nil {
		t.Error("there was room for one more")
	}
	publish(t, js, "results.acme.lan.w2", "other", "x")
	got, _ := messages(t, js, StreamResults)
	if len(got) != maxResults+1 {
		t.Errorf("%d results are waiting, want %d", len(got), maxResults+1)
	}
}

// Each central role finds a consumer that it can read all of its stream through, without
// having to make one.
func TestRolesHaveTheirConsumers(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for stream, tt := range map[string]struct{ consumer, subject string }{
		StreamObservations: {ConsumerIngest, "obs.acme.hq.east.snapshot"},
		StreamIndex:        {ConsumerIndexer, "idx.acme.dev1"},
		StreamEvents:       {ConsumerNotifier, "evt.acme.device.new"},
		StreamResults:      {ConsumerResults, "results.acme.lan.worker1"},
	} {
		publish(t, js, tt.subject, "1", "for "+tt.consumer)
		c, err := js.Consumer(t.Context(), stream, tt.consumer)
		if err != nil {
			t.Errorf("%s has no consumer %s: %v", stream, tt.consumer, err)
			continue
		}
		msg := next(t, c, 10*time.Second)
		if msg == nil || string(msg.Data()) != "for "+tt.consumer {
			t.Errorf("%s read %v", tt.consumer, msg)
			continue
		}
		// Bringing everything up to date mustn't start over.
		if err := msg.DoubleAck(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := EnsureStreams(t.Context(), js, 1); err != nil {
			t.Fatal(err)
		}
		if again := next(t, c, 100*time.Millisecond); again != nil {
			t.Errorf("%s got its message again", tt.consumer)
		}
	}
}

// The workers of an address space share one consumer, and get no jobs of another.
func TestJobConsumersKeepAddressSpacesApart(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	consumers := map[string]jetstream.Consumer{}
	for _, space := range []string{"lan", "lan2"} {
		c, err := js.CreateOrUpdateConsumer(t.Context(), StreamEnrich, JobConsumer("acme", space))
		if err != nil {
			t.Fatal(err)
		}
		consumers[space] = c
		publish(t, js, "enrich.acme."+space+".dev1", space, "in "+space)
	}
	for space, c := range consumers {
		msg := next(t, c, 10*time.Second)
		if msg == nil || string(msg.Data()) != "in "+space {
			t.Errorf("the workers of %s got %v", space, msg)
			continue
		}
		if again := next(t, c, 100*time.Millisecond); again != nil {
			t.Errorf("the workers of %s got %q too", space, again.Data())
		}
	}
}

func TestObservationsArentDropped(t *testing.T) {
	t.Parallel()
	js := startNATS(t).jetStream(t)
	if _, err := ensureStreams(t.Context(), js, Config{ObservationBytes: 4 << 10}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	stored := 0
	for id := range 10 {
		if _, err := js.Publish(t.Context(), "obs.acme.hq.east.snapshot", make([]byte, 1<<10), jetstream.WithMsgID(strconv.Itoa(id))); err != nil {
			break
		}
		stored++
	}
	got, _ := messages(t, js, StreamObservations)
	if stored == 0 || stored == 10 || len(got) != stored {
		t.Errorf("a full stream took %d messages and holds %d, want it to refuse what doesn't fit and to keep the rest", stored, len(got))
	}
}

// A device can change again while the indexer is working on it. The new trigger has to be
// delivered as well, and finishing the old one must not remove it.
func TestARequestReplacedWhileInProgressIsDelivered(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	c, err := js.CreateOrUpdateConsumer(t.Context(), StreamIndex, jetstream.ConsumerConfig{
		Durable: "indexer", AckPolicy: jetstream.AckExplicitPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	publish(t, js, "idx.acme.dev1", "1", "first")
	first := next(t, c, 10*time.Second)
	if first == nil || string(first.Data()) != "first" {
		t.Fatalf("got %v, want the first trigger", first)
	}
	publish(t, js, "idx.acme.dev1", "2", "second")
	if err := first.Ack(); err != nil {
		t.Fatal(err)
	}
	second := next(t, c, 10*time.Second)
	if second == nil || string(second.Data()) != "second" {
		t.Fatalf("got %v, want the second trigger", second)
	}
	if err := second.Ack(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "an acknowledged trigger leaves the stream", func() bool {
		left, _ := messages(t, js, StreamIndex)
		return len(left) == 0
	})
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	for before, want := range map[int]time.Duration{
		0: time.Second, 1: 2 * time.Second, 4: 16 * time.Second, 5: 30 * time.Second, 1 << 30: 30 * time.Second,
	} {
		if got := backoff(time.Second, 30*time.Second, before); got != want {
			t.Errorf("after %d failures: %v, want %v", before, got, want)
		}
	}
}

// An installation from before the streams had limits gets them, with what's in there.
func TestStreamsGetTheirLimitsLater(t *testing.T) {
	t.Parallel()
	js := startNATS(t).jetStream(t)
	for _, c := range streams(Config{}.withDefaults()) {
		if c.Name != StreamObservations && c.Name != StreamResults {
			c.MaxBytes, c.Discard = -1, jetstream.DiscardOld
		}
		if _, err := js.CreateStream(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	publish(t, js, "idx.acme.dev1", "1", "waiting")
	info, err := ensureStreams(t.Context(), js, Config{}.withDefaults())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range info {
		if s.Config.MaxBytes <= 0 {
			t.Errorf("stream %s has no limit", s.Config.Name)
		}
	}
	if left, _ := messages(t, js, StreamIndex); len(left) != 1 {
		t.Errorf("%d triggers left, want 1", len(left))
	}
}

// OBS and RESULTS forget message IDs after a short time, so a client that floods tiny messages
// with large IDs can't fill the server's memory. The others keep the long window.
func TestOpenStreamsForgetIDsSooner(t *testing.T) {
	t.Parallel()
	if openDuplicatesWindow >= duplicatesWindow {
		t.Fatal("the open window should be shorter than the others")
	}
	// At the guard's byte limit, large IDs held for this long must not run the server out of memory.
	if openDuplicatesWindow > 500*time.Millisecond {
		t.Errorf("the open window is %s; keep it short, or a flood of large message IDs fills the server", openDuplicatesWindow)
	}
	js := ensured(t)
	for name, want := range map[string]time.Duration{
		StreamEvents: duplicatesWindow, StreamEnrich: duplicatesWindow, StreamIndex: duplicatesWindow,
		StreamObservations: openDuplicatesWindow, StreamResults: openDuplicatesWindow,
	} {
		s, err := js.Stream(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.CachedInfo().Config.Duplicates; got != want {
			t.Errorf("%s remembers IDs for %s, want %s", name, got, want)
		}
	}
}

// An existing installation gets the shorter window at an upgrade, not only a new one.
func TestAnUpgradeShortensTheWindow(t *testing.T) {
	t.Parallel()
	js := startNATS(t).jetStream(t)
	for _, c := range streams(Config{}.withDefaults()) {
		if c.Name == StreamHeartbeats {
			continue // the old version didn't have that one
		}
		c.Duplicates = duplicatesWindow // the old version kept the long window on every stream
		if _, err := js.CreateStream(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ensureStreams(t.Context(), js, Config{}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	s, err := js.Stream(t.Context(), StreamObservations)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.CachedInfo().Config.Duplicates; got != openDuplicatesWindow {
		t.Errorf("after an upgrade OBS remembers IDs for %s, want %s", got, openDuplicatesWindow)
	}
}

// One eye can't take all of StreamObservations: each subject, obs.<org>.<site>.<eye>.<kind>, holds at
// most maxObservations, and what doesn't fit is refused so the eye keeps it, while another eye's
// subject is untouched and the first message is still there.
func TestOneEyeCantFillTheObservations(t *testing.T) {
	t.Parallel()
	js := ensured(t)
	for n := range maxObservations {
		publish(t, js, "obs.acme.hq.east.passive", strconv.Itoa(n), "x")
	}
	if _, err := js.Publish(t.Context(), "obs.acme.hq.east.passive", []byte("x")); err == nil {
		t.Error("there was room for one more on a full subject")
	}
	publish(t, js, "obs.acme.hq.west.passive", "other", "x")
	got, _ := messages(t, js, StreamObservations)
	if len(got) != maxObservations+1 {
		t.Errorf("%d observations are waiting, want %d", len(got), maxObservations+1)
	}
}

// The running stream really has the cap, so a changed default is noticed. It's there on a fresh
// stream and after an upgrade of one that had none.
func TestTheObservationsCapIsInTheConfig(t *testing.T) {
	t.Parallel()
	js := startNATS(t).jetStream(t)
	// An old installation: OBS without the per-subject cap.
	for _, c := range streams(Config{}.withDefaults()) {
		if c.Name == StreamObservations {
			c.MaxMsgsPerSubject, c.DiscardNewPerSubject = 0, false
		}
		if c.Name == StreamHeartbeats {
			continue // the old version didn't have that one
		}
		if _, err := js.CreateStream(t.Context(), c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ensureStreams(t.Context(), js, Config{}.withDefaults()); err != nil {
		t.Fatal(err)
	}
	s, err := js.Stream(t.Context(), StreamObservations)
	if err != nil {
		t.Fatal(err)
	}
	c := s.CachedInfo().Config
	if c.MaxMsgsPerSubject != maxObservations || !c.DiscardNewPerSubject {
		t.Errorf("OBS caps a subject at %d, per-subject discard %v; want %d and true", c.MaxMsgsPerSubject, c.DiscardNewPerSubject, maxObservations)
	}
	if c.MaxBytes != DefaultObservationBytes {
		t.Errorf("OBS holds %d bytes, want %d", c.MaxBytes, DefaultObservationBytes)
	}
}
