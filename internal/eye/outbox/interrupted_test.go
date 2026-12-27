package outbox

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const interrupted = envelopev1.GapReason_GAP_REASON_INTERRUPTED

// crash opens the file again after an eye that ended in the middle of its work. Nothing is left but the file.
func (b *box) crash(t testing.TB) {
	t.Helper()
	if err := b.db.Close(); err != nil {
		t.Fatal(err)
	}
	b.open(t)
}

// fillDisk has every write fail until the function that it returns is called.
func (b *box) fillDisk() (works func()) {
	o, db := b.Outbox, b.db
	o.db = &bolt.DB{} // one that isn't open
	return func() { o.db = db }
}

// gapText is a marker's reason and span, in seconds since the test began.
func gapText(env *envelopev1.Envelope) string {
	g := env.GetGap()
	if g == nil {
		return env.GetKind().String()
	}
	s := func(t time.Time) float64 { return t.Sub(t0).Seconds() }
	return fmt.Sprintf("%s %v to %v", strings.TrimPrefix(g.GetReason().String(), "GAP_REASON_"), s(g.GetLostFrom().AsTime()), s(g.GetLostTo().AsTime()))
}

func (b *box) want(t *testing.T, what string, want ...string) {
	t.Helper()
	var got []string
	for _, env := range b.drain(t) {
		got = append(got, gapText(env))
	}
	if strings.Join(got, "; ") != strings.Join(want, "; ") {
		t.Errorf("%s: got %q, want %q", what, got, want)
	}
}

// An eye that's updated or restarted as usual has nothing to report, however often that is.
func TestAnOrdinaryRestartLeavesNoGap(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	for n := range 60 {
		b.clk.now = b.clk.now.Add(time.Duration(n) * time.Minute)
		switch n % 5 {
		case 0: // it does nothing at all
		case 1:
			b.add(t, arp(b.clk.now, 10))
		case 2: // what's undelivered waits
			b.add(t, arp(b.clk.now, 10))
			b.next(t)
		case 3: // it delivers what it can when it stops, and that takes too long
			b.add(t, arp(b.clk.now, 10))
			if err := b.Finish(); err != nil {
				t.Fatal(err)
			}
			b.done(t, b.next(t)...)
			if err := b.Tidy(); err != nil {
				t.Fatal(err)
			}
			b.crash(t)
		case 4: // the disk was full in between, and that's settled
			works := b.fillDisk()
			if b.Add(arp(b.clk.now, 10)) == nil {
				t.Fatal("it could be stored on a full disk")
			}
			works()
			b.add(t)
			b.done(t, b.next(t)...)
		}
		b.clk.now = b.clk.now.Add(time.Hour)
		b.reopen(t)
	}
	for _, env := range b.drain(t) {
		if env.GetGap().GetReason() == interrupted {
			t.Errorf("there's a marker: %s", gapText(env))
		}
	}
}

// A loss that can't be written down is reported as soon as there's room again. If the eye ends before that, the
// next one only knows that something may be missing since the last time that something could be written.
func TestALossThatCannotBeWritten(t *testing.T) {
	t.Parallel()
	deliver := func(t *testing.T, b *box, works func()) {
		t.Helper()
		works()
		before := b.writes(t)
		b.done(t, b.next(t)...)
		if wrote := b.writes(t) > before; wrote != (len(b.held(t)) == 0) {
			t.Errorf("it was written: %v, and %d messages are in the file", wrote, len(b.held(t)))
		}
		b.crash(t)
	}
	for name, tt := range map[string]struct {
		end  func(t *testing.T, b *box, works func())
		want string
	}{
		"there's room again": {func(t *testing.T, b *box, works func()) {
			t.Helper()
			works()
			b.add(t)
		}, "OUTBOX_SIZE 600 to 600"},
		"there's room when it stops": {func(t *testing.T, b *box, works func()) {
			t.Helper()
			works()
			b.reopen(t)
		}, "OUTBOX_SIZE 600 to 600"},
		"something is delivered first":                      {deliver, "INTERRUPTED 240 to 1200"},
		"so much is delivered first that it's written down": {deliver, "INTERRUPTED 240 to 1200"},
		"it's killed": {func(t *testing.T, b *box, works func()) {
			t.Helper()
			works()
			b.crash(t)
		}, "INTERRUPTED 240 to 1200"},
		"it stops": {func(t *testing.T, b *box, works func()) {
			t.Helper()
			if b.Finish() == nil {
				t.Error("it could be finished on a full disk")
			}
			works()
			b.crash(t)
		}, "INTERRUPTED 240 to 1200"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t, Options{})
			b.clk.now = t0.Add(5 * time.Minute)
			written := name == "so much is delivered first that it's written down"
			if b.add(t, arp(b.clk.now, 10)); written {
				for range Window - 1 {
					b.add(t, arp(b.clk.now, 10))
				}
			}
			b.clk.now = t0.Add(10 * time.Minute)
			works := b.fillDisk()
			if err := b.Add(arp(b.clk.now, 10)); err == nil {
				t.Fatal("it could be stored on a full disk")
			}
			if h := b.Health(); h.Problem == nil || h.Dropped != 1 {
				t.Errorf("its health is %+v", h)
			}
			b.clk.now = t0.Add(20 * time.Minute)
			tt.end(t, b, works)
			want := []string{"KIND_PASSIVE", tt.want}
			if written {
				want = want[1:]
			}
			b.want(t, "what arrives", want...)
			b.reopen(t)
			b.want(t, "what arrives later")
		})
	}
}

// Whoever is killed again and again, and can't deliver anything, doesn't fill the disk with markers.
func TestAnEyeThatIsKilledAgainAndAgain(t *testing.T) {
	t.Parallel()
	b := newBox(t, Options{})
	b.add(t, arp(t0, 10))
	for range 50 {
		b.clk.now = b.clk.now.Add(time.Minute)
		b.crash(t)
	}
	if n := b.Health().Messages; n != 2 {
		t.Errorf("there are %d messages, want the event and one marker", n)
	}
	b.add(t, arp(b.clk.now, 10))
	b.clk.now = b.clk.now.Add(10 * time.Minute)
	b.crash(t)
	b.want(t, "what arrives", "KIND_PASSIVE", "INTERRUPTED -60 to 3000", "KIND_PASSIVE", "INTERRUPTED 2940 to 3600")
}

func TestWhatAnInterruptionIsAbout(t *testing.T) {
	t.Parallel()
	t.Run("no more than what would have been kept", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{MaxAge: time.Hour})
		b.clk.now = t0.Add(48 * time.Hour)
		b.crash(t)
		b.want(t, "what arrives", fmt.Sprintf("INTERRUPTED %d to %d", 47*3600, 48*3600))
	})
	t.Run("not another eye", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{})
		b.opts.Owner = "acme/west"
		b.crash(t)
		b.want(t, "what arrives")
	})
	t.Run("not an eye that never said so", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{})
		if err := b.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(metaBucket).Delete(sinceKey) }); err != nil {
			t.Fatal(err)
		}
		b.crash(t)
		b.want(t, "what arrives")
	})
	t.Run("everything it can collect", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{})
		b.crash(t)
		got := b.drain(t)
		if len(got) != 1 || len(got[0].GetGap().GetLosses()) != len(envelopev1.Method_name)-1+len(envelopev1.PassiveProtocol_name)-1 {
			t.Errorf("got %v", got)
		}
	})
	t.Run("also if something comes after the end", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{})
		if err := b.Finish(); err != nil {
			t.Fatal(err)
		}
		b.add(t, arp(t0, 10))
		b.crash(t)
		b.want(t, "what arrives", "KIND_PASSIVE", "INTERRUPTED -60 to 0")
	})
	t.Run("a disk that's still full at the next start", func(t *testing.T) {
		t.Parallel()
		b := newBox(t, Options{})
		b.clk.now = t0.Add(time.Minute)
		if err := b.db.Close(); err != nil {
			t.Fatal(err)
		}
		o := &Outbox{opts: b.opts, added: make(chan struct{}, 1), tried: map[uint64]bool{}}
		if err := o.load(b.path); err != nil { // and that's as far as it gets
			t.Fatal(err)
		}
		if err := o.db.View(func(tx *bolt.Tx) error {
			if at := binary.BigEndian.Uint64(tx.Bucket(metaBucket).Get(sinceKey)); at != uint64(t0.UnixNano()) {
				t.Errorf("the note says %d, want %d", at, t0.UnixNano())
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		b.Outbox = o
		b.clk.now = t0.Add(2 * time.Minute)
		b.crash(t)
		b.want(t, "what arrives", "INTERRUPTED -60 to 120")
	})
}

// ---------------------------------------------------------------- a real process

// asEye has the outbox that this program is to fill if it's started as the eye in the tests below.
const asEye = "PANOPTES_TEST_OUTBOX"

func TestMain(m *testing.M) {
	if path := os.Getenv(asEye); path != "" {
		if err := collectUntilKilled(path); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// collectUntilKilled puts one event after the other into an outbox, and says which. Someone who's told that
// something failed knows it without the outbox.
func collectUntilKilled(path string) error {
	signal.Ignore(syscall.SIGXFSZ) // then a write that takes a file over its limit fails, like one to a full disk
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	o, err := Open(path, Options{Owner: "acme/east"})
	if err != nil {
		return err
	}
	if room, _ := strconv.Atoi(os.Getenv("PANOPTES_TEST_ROOM")); room > 0 {
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: uint64(room), Max: uint64(room)}); err != nil {
			return err
		}
	}
	for {
		select {
		case <-stop:
			return o.Close()
		default:
		}
		now := time.Now()
		said := "stored"
		fmt.Printf("collected %d\n", now.UnixNano())
		if err := o.Add(arp(now, 3000)); err != nil {
			said = "failed"
		}
		fmt.Printf("%s %d\n", said, now.UnixNano())
	}
}

// collector is a process that runs the above.
type collector struct {
	cmd   *exec.Cmd
	lines *bufio.Scanner
	// at has when each event was, by what became of it.
	at map[string][]time.Time
}

func collectInto(t *testing.T, path string, room int) *collector {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0]) //nolint:gosec // it's this very program
	cmd.Env = append(os.Environ(), asEye+"="+path, fmt.Sprintf("PANOPTES_TEST_ROOM=%d", room))
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return &collector{cmd: cmd, lines: bufio.NewScanner(out), at: map[string][]time.Time{}}
}

// until reads what it says until something has become of so many events. Without a word, it reads to the end.
func (c *collector) until(t *testing.T, word string, n int) {
	t.Helper()
	for c.lines.Scan() {
		what, at, _ := strings.Cut(c.lines.Text(), " ")
		if nanos, err := strconv.ParseInt(at, 10, 64); err == nil {
			c.at[what] = append(c.at[what], time.Unix(0, nanos))
		}
		if word != "" && len(c.at[word]) >= n {
			return
		}
	}
	if word != "" {
		t.Fatalf("it ended before %d events had %s", n, word)
	}
}

// stop ends it with a signal, and reads the rest.
func (c *collector) stop(t *testing.T, how os.Signal) {
	t.Helper()
	if err := c.cmd.Process.Signal(how); err != nil {
		t.Fatal(err)
	}
	c.until(t, "", 0)
	if err := c.cmd.Wait(); err != nil && how != syscall.SIGKILL {
		t.Errorf("it ended with %v", err)
	}
}

// account checks that every event is in the outbox or in a gap, and returns the reasons of the gaps.
func (c *collector) account(t *testing.T, path string) (reasons []envelopev1.GapReason) {
	t.Helper()
	b := &box{path: path, opts: Options{Owner: "acme/east"}, clk: &clock{time.Now()}}
	b.open(t)
	defer func() { _ = b.Close() }()
	arrived, gaps := map[int64]bool{}, []*envelopev1.GapMarker{}
	for _, env := range b.drain(t) {
		if g := env.GetGap(); g != nil {
			gaps, reasons = append(gaps, g), append(reasons, g.GetReason())
			continue
		}
		arrived[env.GetPassive().GetObservedAt().AsTime().UnixNano()] = true
	}
	for _, at := range c.at["collected"] {
		in := arrived[at.UnixNano()]
		for _, g := range gaps {
			in = in || !g.GetLostFrom().AsTime().After(at) && !g.GetLostTo().AsTime().Before(at)
		}
		if !in {
			t.Errorf("the event from %v is lost, and no marker says so", at)
		}
	}
	return reasons
}

func TestAnEyeThatIsKilled(t *testing.T) {
	t.Parallel()
	for n := range 5 {
		path := filepath.Join(t.TempDir(), "outbox.db")
		c := collectInto(t, path, 0)
		c.until(t, "collected", 10+n)
		c.stop(t, syscall.SIGKILL)
		if got := c.account(t, path); len(got) != 1 || got[0] != interrupted {
			t.Errorf("the gaps are %v", got)
		}
	}
	path := filepath.Join(t.TempDir(), "outbox.db")
	c := collectInto(t, path, 0)
	c.until(t, "stored", 10)
	c.stop(t, syscall.SIGTERM)
	if got := c.account(t, path); len(got) != 0 {
		t.Errorf("after an ordinary stop, the gaps are %v", got)
	}
}

func TestAnEyeOnAFullDisk(t *testing.T) {
	t.Parallel()
	for name, how := range map[string]os.Signal{"killed": syscall.SIGKILL, "stopped": syscall.SIGTERM} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "outbox.db")
			c := collectInto(t, path, 256<<10)
			c.until(t, "failed", 20)
			c.stop(t, how)
			if len(c.at["stored"]) == 0 {
				t.Error("nothing was stored before the disk was full")
			}
			got := c.account(t, path)
			if len(got) == 0 {
				t.Error("there's no gap")
			}
		})
	}
}
