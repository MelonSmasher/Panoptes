package ingest

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

func TestReadingBusyConsumer(t *testing.T) {
	now := time.Now()
	info := &jetstream.ConsumerInfo{NumPending: 5, NumAckPending: 1}
	for seq := uint64(10); seq < 100; seq++ {
		info.AckFloor.Stream = seq
		if !caughtUp(info, []observationMark{{seq, now.Add(-59 * time.Second)}, {seq + 2, now}}, now) {
			t.Fatal("recent messages behind the floor should not block silence checks")
		}
		if caughtUp(info, []observationMark{{seq, now.Add(-time.Minute)}, {seq + 1, now}}, now) {
			t.Fatal("old messages could still be unacknowledged")
		}
		now = now.Add(15 * time.Second)
	}
}

func TestReadingCheckGap(t *testing.T) {
	now := time.Now()
	var window observationWindow
	for _, s := range []int{0, 15, 30, 45} {
		at := now.Add(time.Duration(s) * time.Second)
		window.check(at, s != 15)
		if !window.since.Equal(now) {
			t.Fatalf("short gap at %d restarted the wait: %+v", s, window)
		}
	}
	window.check(now.Add(105*time.Second), false)
	if !window.since.IsZero() {
		t.Fatal("kept an old checkpoint")
	}
	window.check(now.Add(120*time.Second), true)
	window.check(now.Add(200*time.Second), true)
	if !window.since.Equal(now.Add(200 * time.Second)) {
		t.Fatal("no samples for over a minute", window)
	}
}

func TestRetirementWaitsForAReadingInFlight(t *testing.T) {
	now := time.Now()
	info := &jetstream.ConsumerInfo{NumAckPending: 1}
	info.AckFloor.Stream = 9
	marks := []observationMark{{9, now.Add(-30 * time.Second)}, {10, now.Add(-25 * time.Second)}}
	if !caughtUp(info, marks, now) {
		t.Fatal("the normal lag check should allow this")
	}
	empty := now.Add(-20 * time.Second)
	if at := drainedThrough(info, marks, now); at == nil || !at.Before(empty) {
		t.Fatal("the empty outbox overtook a successful reading", at)
	}
	info.NumAckPending = 0
	info.AckFloor.Stream = 10
	if at := drainedThrough(info, marks, now); at == nil || at.Before(empty) {
		t.Fatal("the acknowledged reading still blocks the check", at)
	}
}
