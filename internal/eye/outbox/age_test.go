package outbox

import (
	"os"
	"runtime"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/outbox/boottime"
)

func TestExpiryWhileDraining(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 1), arp(t0, 1))
	b.done(t, b.next(t)[0])
	b.clk.now = t0.Add(DefaultMaxAge + time.Second)
	if g := sent(t, b.next(t)[0]).GetGap(); g.GetReason() != envelopev1.GapReason_GAP_REASON_OUTBOX_AGE {
		t.Errorf("another expired event was offered to the bus, gap %v", g)
	}
}

func TestFutureInsertionGetsAtMostAnotherWeek(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.clk.now = t0.Add(30 * 24 * time.Hour)
	event := arp(b.clk.now, 1)
	b.add(t, event)
	b.clk.now = t0
	b.reopen(t)
	m := b.next(t)[0]
	if m.ID != event.GetMessageId() || !m.Added.Equal(t0) || !sent(t, m).GetPassive().GetObservedAt().AsTime().Equal(event.GetCreatedAt().AsTime()) {
		t.Errorf("future insertion was not corrected independently of the observation: %v", m.Added)
	}
	b.clk.now = t0.Add(DefaultMaxAge - time.Minute)
	b.reopen(t)
	if b.next(t)[0].ID != m.ID {
		t.Error("the event was dropped early")
	}
	b.clk.now = t0.Add(DefaultMaxAge + time.Minute)
	if sent(t, b.next(t)[0]).GetGap() == nil {
		t.Error("restart renewed the lifetime again")
	}
}

func TestForwardWallClockJumpDoesNotExpireData(t *testing.T) {
	t.Parallel()
	b, err := Open(t.TempDir()+"/outbox.db", Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	event := arp(time.Now(), 1)
	if err := b.Add(event); err != nil {
		t.Fatal(err)
	}
	b.opts.Now = func() time.Time { return time.Now().Add(30 * 24 * time.Hour) }
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	if got, err := b.Next(1 << 20); err != nil || len(got) != 1 || got[0].ID != event.GetMessageId() {
		t.Errorf("a wall clock change cost an event: %v, %v", got, err)
	}
}

func TestExpiryBehindAFutureMessage(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.clk.now = t0.Add(30 * 24 * time.Hour)
	b.add(t, arp(b.clk.now, 1))
	b.clk.now = t0
	b.add(t, arp(t0, 1))
	b.clk.now = t0.Add(DefaultMaxAge + time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	if b.Health().Dropped == 0 {
		t.Error("a future message protected an expired event")
	}
}

func TestClockCorrectionBeforeRestart(t *testing.T) {
	t.Parallel()
	for _, skew := range []time.Duration{-30 * 24 * time.Hour, 30 * 24 * time.Hour} {
		t.Run(skew.String(), func(t *testing.T) {
			boot := boottime.Moment{Boot: "one", Uptime: time.Minute}
			b := newBox(t, Options{boot: func() (boottime.Moment, error) { return boot, nil }})
			b.clk.now = t0.Add(skew)
			first := arp(b.clk.now, 1)
			b.add(t, first)
			boot.Uptime += time.Hour
			b.clk.now = t0.Add(time.Hour)
			second := arp(b.clk.now, 1)
			b.add(t, second)
			if err := b.db.View(func(tx *bolt.Tx) error {
				k, v := tx.Bucket(queueBucket).Cursor().Last()
				m, err := decode(k, v)
				if err == nil && !m.Added.Equal(b.clk.now) {
					t.Errorf("the raw stamp is %v, want %v", m.Added, b.clk.now)
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			b.reopen(t)
			got := b.next(t)
			if len(got) != 2 || got[0].ID != first.GetMessageId() || got[1].ID != second.GetMessageId() ||
				!got[0].Added.Equal(t0) || !got[1].Added.Equal(b.clk.now) {
				t.Fatal("the restart lost data or changed the elapsed time")
			}
			boot.Uptime += DefaultMaxAge - 30*time.Minute
			b.clk.now = b.clk.now.Add(DefaultMaxAge - 30*time.Minute)
			list := b.drain(t)
			if len(list) != 2 || list[0].GetGap() == nil || list[1].GetMessageId() != second.GetMessageId() {
				t.Fatal("only the older entry should have expired")
			}
		})
	}
}

func TestSuspendCountsTowardsAge(t *testing.T) {
	t.Parallel()
	boot := boottime.Moment{Boot: "one", Uptime: time.Hour}
	b := newBox(t, Options{boot: func() (boottime.Moment, error) { return boot, nil }})
	b.add(t, arp(t0, 1))
	boot.Uptime += DefaultMaxAge + time.Hour
	b.clk.now = t0.Add(DefaultMaxAge + time.Hour)
	if sent(t, b.next(t)[0]).GetGap() == nil {
		t.Error("data from before a long suspend still offered")
	}
}

// PANOPTES_FULL_OUTBOX=1 exercises the default 512 MiB limit with GOMEMLIMIT=64MiB.
// A normal unit run uses the same page sizes and a smaller queue.
func TestClockStepWithFullQueue(t *testing.T) {
	limit := int64(4 << 20)
	if os.Getenv("PANOPTES_FULL_OUTBOX") == "1" {
		limit = DefaultMaxBytes
	}
	boot := boottime.Moment{Boot: "one", Uptime: time.Minute}
	b := newBox(t, Options{MaxBytes: limit, boot: func() (boottime.Moment, error) { return boot, nil }})
	for b.Health().Bytes < limit-(1<<20) {
		_, chunks := sweep(t0, 4, (256<<10)-512)
		b.add(t, chunks...)
	}
	before := b.Health()
	var start, end runtime.MemStats
	runtime.ReadMemStats(&start)
	b.clk.now = t0.Add(-30 * 24 * time.Hour)
	if err := b.Tidy(); err != nil {
		t.Fatal(err)
	}
	runtime.ReadMemStats(&end)
	allocated := end.TotalAlloc - start.TotalAlloc
	t.Logf("queue %d bytes, clock correction allocated %d bytes", before.Bytes, allocated)
	if allocated > 32<<20 || b.Health().Dropped != 0 || b.Health().Messages != before.Messages {
		t.Fatal("the clock correction rewrote or dropped the queue")
	}
	b.reopen(t)
	if b.Health().Messages != before.Messages || !b.next(t)[0].Added.Equal(b.clk.now) {
		t.Fatal("the correction did not survive restart")
	}
}

func TestClockStepOnlyMovesThisBoot(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	for _, skew := range []time.Duration{-30 * day, 3 * day} {
		t.Run(skew.String(), func(t *testing.T) {
			boot := boottime.Moment{Boot: "one", Uptime: time.Hour}
			b := newBox(t, Options{boot: func() (boottime.Moment, error) { return boot, nil }})
			first := arp(t0, 1)
			b.add(t, first)
			boot = boottime.Moment{Boot: "two", Uptime: time.Minute}
			b.clk.now = t0.Add(3*day + skew)
			b.reopen(t)
			second := arp(b.clk.now, 1)
			b.add(t, second)
			boot.Uptime += time.Hour
			b.clk.now = t0.Add(3*day + time.Hour)
			b.reopen(t)
			got := b.next(t)
			if len(got) != 2 || !got[0].Added.Equal(t0) || !got[1].Added.Equal(t0.Add(3*day)) {
				t.Fatal("the correction changed the age of an earlier boot")
			}
			boot.Uptime += 4 * day
			b.clk.now = b.clk.now.Add(4 * day)
			list := b.drain(t)
			if len(list) != 2 || list[0].GetGap() == nil || list[1].GetMessageId() != second.GetMessageId() {
				t.Fatal("only the first boot's entry should have expired")
			}
		})
	}
}

func TestUnreadableAgeClockKeepsQueue(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	event := arp(t0, 1)
	b.add(t, event)
	if err := b.Finish(); err != nil {
		t.Fatal(err)
	}
	if err := b.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Put(ageKey, []byte("{"))
	}); err != nil {
		t.Fatal(err)
	}
	b.reopen(t)
	if got := b.next(t); len(got) != 1 || got[0].ID != event.GetMessageId() {
		t.Error("bad clock metadata cost a queued observation")
	}
}

func TestLaterBootCannotPullAnOldCapBack(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	boot := boottime.Moment{Boot: "first", Uptime: time.Minute}
	b := newBox(t, Options{boot: func() (boottime.Moment, error) { return boot, nil }})
	b.add(t, arp(t0, 1))
	reboot := func(id string, at time.Time) {
		t.Helper()
		if err := b.Finish(); err != nil {
			t.Fatal(err)
		}
		boot = boottime.Moment{Boot: id, Uptime: time.Minute}
		b.clk.now = at
		b.reopen(t)
	}
	reboot("behind", t0.Add(-30*day))
	if got := b.next(t)[0].Added; !got.Equal(b.clk.now) {
		t.Fatalf("future insertion was not capped: %v", got)
	}
	b.clk.now = t0.Add(day)
	if got := b.next(t)[0].Added; !got.Equal(t0) {
		t.Fatalf("first correction lost the stamp: %v", got)
	}
	reboot("ahead", t0.Add(5*day))
	b.clk.now = t0.Add(2 * day)
	if got := b.next(t)[0].Added; !got.Equal(t0) {
		t.Fatalf("second correction made the old entry older: %v", got)
	}
}
