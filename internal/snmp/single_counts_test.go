package snmp

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// countsEye numbers the readings of single devices, and can crash, lose its disk and have a wrong clock. It knows what the server
// does: a reading whose number isn't higher than the last one of that device is dropped.
type countsEye struct {
	*singleSeqStore
	t      *testing.T
	file   string
	clock  time.Time
	last   map[string]uint64 // of each device, as the server knows it
	writes int
	full   bool // the disk
	torn   bool // the power fails in the middle of the next write
	what   string
}

func newCountsEye(t *testing.T) *countsEye {
	t.Helper()
	e := &countsEye{t: t, file: filepath.Join(t.TempDir(), "single.json"), clock: time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC), last: map[string]uint64{}}
	e.starts()
	return e
}

// starts is what an eye does that starts with what's on the disk, whatever became of the one before.
func (e *countsEye) starts() {
	e.singleSeqStore = openSingleSeqStore(e.file, nil)
	e.now = func() time.Time { return e.clock }
	e.put = func(path string, v any) error {
		switch {
		case e.full:
			return syscall.ENOSPC
		case e.torn:
			_ = os.WriteFile(filepath.Join(filepath.Dir(path), ".single-seq-1"), []byte(`{"a":17`), 0o600)
			return errors.New("the power is gone")
		}
		e.writes++
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return os.WriteFile(path, raw, 0o600) // a test needn't wait for the disk
	}
}

// reads gives a reading its number, and returns false if there's none, so nothing is sent.
func (e *countsEye) reads(device string) bool {
	e.t.Helper()
	n, err := e.reserve(device)
	if err != nil {
		return false
	}
	if n <= e.last[device] {
		e.t.Fatalf("%sa reading of %s has the number %d after %d, so the server drops it", e.what, device, n, e.last[device])
	}
	e.last[device] = n
	return true
}

// However many devices there are, the disk is written about once an hour. It was once for each reading.
func TestReadingCountsAreWrittenOnceAnHour(t *testing.T) {
	t.Parallel()
	e := newCountsEye(t)
	for minute := range 24 * 60 {
		if minute == 1 {
			e.writes = 0 // each new device was one
		}
		for n := range 100 {
			e.reads(fmt.Sprintf("ups-%d", n))
		}
		e.clock = e.clock.Add(time.Minute)
	}
	if e.writes < 20 || e.writes > 25 {
		t.Errorf("the disk was written %d times in a day", e.writes)
	}
}

// The eye crashes at any moment, also in the middle of a write, or stops as it should. Its clock is set back and ahead, and its disk is full for a while.
// No number is ever used twice, and none is lower than one before.
func TestPropertyReadingCountsNeverGoBack(t *testing.T) {
	t.Parallel()
	none := 0
	for seed := range seeds(t, 60) {
		r := randomFor(seed)
		e := newCountsEye(t)
		e.what = fmt.Sprintf("seed %d: ", seed)
		for range 300 {
			switch r.IntN(11) {
			case 0:
				e.starts()
			case 1:
				e.release()
				e.starts()
			case 2:
				e.clock = e.clock.Add(-time.Duration(r.Int64N(int64(48 * time.Hour))))
			case 3:
				e.clock = e.clock.Add(time.Duration(r.Int64N(int64([]time.Duration{time.Hour, 100 * 24 * time.Hour}[r.IntN(2)]))))
			case 4:
				e.full = !e.full
			case 5:
				e.torn = true
			default:
				e.clock = e.clock.Add(time.Duration(r.Int64N(int64(20 * time.Minute))))
			}
			for range r.IntN(5) {
				if !e.reads([]string{"a", "b", "c"}[r.IntN(3)]) {
					none++
				}
			}
			if e.torn {
				e.starts() // the power is back
				e.torn = false
			}
		}
	}
	if none == 0 {
		t.Error("every reading had a number, so the disk was never full")
	}
}

// What the eye has written is lost: the file is gone, half of it is there, or it's an old copy. The clock is right, so it's still ahead of everything
// that was used.
func TestReadingCountsWithoutTheFile(t *testing.T) {
	t.Parallel()
	for what, left := range map[string]func(old []byte) []byte{
		"it's gone": func([]byte) []byte { return nil }, "it's empty": func([]byte) []byte { return []byte{} },
		"half of it is there": func(old []byte) []byte { return old[:len(old)/2] }, "it's an old copy": func(old []byte) []byte { return old },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			e := newCountsEye(t)
			e.reads("a")
			old, err := os.ReadFile(e.file)
			if err != nil {
				t.Fatal(err)
			}
			for range 200 {
				e.clock = e.clock.Add(time.Minute)
				e.reads("a")
			}
			if err := os.Remove(e.file); err != nil {
				t.Fatal(err)
			}
			if raw := left(old); raw != nil {
				if err := os.WriteFile(e.file, raw, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e.starts()
			e.clock = e.clock.Add(time.Second)
			if e.reads("a"); e.last["a"] != uint64(e.clock.Unix()) {
				t.Errorf("it goes on with %d, and by the clock it's %d", e.last["a"], e.clock.Unix())
			}
		})
	}
}

// A full disk stops nothing as long as there are reserved numbers. After that, nothing is sent, and it goes on once there's room.
func TestReadingCountsOnAFullDisk(t *testing.T) {
	t.Parallel()
	e := newCountsEye(t)
	e.reads("a")
	e.full = true
	for minute := 1; minute <= 90; minute++ {
		e.clock = e.clock.Add(time.Minute)
		if got := e.reads("a"); got != (minute <= 60) {
			t.Fatalf("after %d minutes, it has a number: %v", minute, got)
		}
	}
	e.full = false
	if !e.reads("a") {
		t.Error("there's room again, and it has no number")
	}
}

// An eye that has crashed goes on after what was reserved, which is an hour ahead at most. One that was stopped gives that back, and what a write left
// behind that the power has cut off is gone.
func TestReadingCountsAfterAStart(t *testing.T) {
	t.Parallel()
	e := newCountsEye(t)
	e.reads("a")
	clock := uint64(e.clock.Unix())
	half := filepath.Join(filepath.Dir(e.file), ".single-seq-17")
	if err := os.WriteFile(half, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.starts()
	if e.reads("a"); e.last["a"] != clock+3601 {
		t.Errorf("after a crash it goes on with %d, want an hour after %d", e.last["a"], clock)
	}
	if _, err := os.Stat(half); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("half a file is still there: %v", err)
	}
	e.clock = e.clock.Add(2 * time.Hour)
	e.reads("a")
	e.release()
	e.starts()
	e.clock = e.clock.Add(time.Second)
	if e.reads("a"); e.last["a"] != uint64(e.clock.Unix()) {
		t.Errorf("after a stop it goes on with %d, and by the clock it's %d", e.last["a"], e.clock.Unix())
	}
}
