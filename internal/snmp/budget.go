package snmp

import (
	"context"
	"encoding/json"
	"hash/maphash"
	"maps"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What a device says is in memory until its run is over, and an eye has 512 MB for everything. So
// there's a limit to what one run of a method takes, in all of its contexts together.
const (
	// maxCells is how many values it can be. The forwarding table of 200,000 hosts has twice as many.
	maxCells = 400_000
	// maxPayload is how many bytes they can be. What becomes of them stays well below the 16 MiB that
	// ingest takes for a snapshot.
	maxPayload = 7 << 20
	// maxMembers is how many ports can be in all of its lists of ports together. Such a list has a bit
	// for each port, so what's a byte on the way here is up to eight numbers in memory, and more than
	// that in a snapshot. 200 ports that carry 1,000 VLANs, tagged, are 200,000.
	maxMembers = 1_000_000
	// smallPart is the part of that that any run can take at any time: an eighth. For more, runs take
	// turns, one of all devices at a time.
	smallPart = 8
	// maxValue is how long a single value can be. The longest that makes sense is a list of a few
	// thousand ports, with a bit for each.
	maxValue = 4 << 10
)

// budget is what a run may still take. A nil one has no limits, for a look at a few values.
type budget struct {
	cells, payload, members          int
	maxCells, maxPayload, maxMembers int
	large, spent                     bool
	// grow is called once, when the run turns out to be a large one. It waits for its turn.
	grow func(context.Context) error
}

func newBudget() *budget {
	return &budget{maxCells: maxCells, maxPayload: maxPayload, maxMembers: maxMembers}
}

var errSpent = &failure{
	code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
	msg:  "the device has more to say about this than an eye can take in, so nothing of it is used",
}

// errQuiet is about what a device went quiet over.
var errQuiet = &failure{
	code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT,
	msg:  "the switch went quiet when it was asked for this, so it isn't asked again for at least an hour",
}

var errHeld = &failure{
	code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER,
	msg:  "the last run was too much for the eye, so it waits before it tries this again; reading the device by hand tries it now",
}

// take counts a value, whether or not it makes sense. An error is why nothing more can be read.
func (b *budget) take(ctx context.Context, index oid.OID, v value) error {
	b.cells++
	b.payload += 2*len(index) + v.size()
	return b.check(ctx)
}

// unpack counts the ports of a list, before anybody makes one of them.
func (b *budget) unpack(ctx context.Context, ports int) error {
	b.members += ports
	return b.check(ctx)
}

func (b *budget) check(ctx context.Context) error {
	if b.cells > b.maxCells || b.payload > b.maxPayload || b.members > b.maxMembers {
		b.spent = true
		return errSpent
	}
	if b.large || b.cells <= b.maxCells/smallPart && b.payload <= b.maxPayload/smallPart && b.members <= b.maxMembers/smallPart {
		return nil
	}
	b.large = true
	if b.grow == nil {
		return nil
	}
	return b.grow(ctx)
}

// over is whether a run has taken all it may.
func (b *budget) over() bool { return b != nil && b.spent }

// size is about how much of the answer a value was.
func (v value) size() int {
	switch is := v.is.(type) {
	case []byte:
		return len(is)
	case string:
		return len(is)
	}
	return 4
}

var hashSeed = maphash.MakeSeed()

// digest stands for an index in a set of many. It's a tenth of the size.
func digest(index oid.OID) uint64 {
	var h maphash.Hash
	h.SetSeed(hashSeed)
	for _, n := range index {
		_, _ = h.Write([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}) //nolint:gosec // all of its bytes
	}
	return h.Sum64()
}

const (
	// A run that was too large, or that the eye didn't survive, isn't tried again for this long. It
	// doubles each time, up to maxHold.
	firstHold = time.Hour
	maxHold   = 24 * time.Hour
)

// holds are the runs that have to wait, and it remembers them across restarts of the eye. Otherwise a
// device that's too much for it would be the first thing that it reads again, over and over.
//
// Only large runs are in here, and those that a device went quiet over, so the file is hardly ever written.
type holds struct {
	mu   sync.Mutex
	path string // empty: they're only in memory
	runs map[string]*hold
}

type hold struct {
	// At is when it last didn't go well, and Until is when it can run again.
	At    time.Time `json:"at"`
	Until time.Time `json:"until"`
	// Failures is how often in a row it didn't go well.
	Failures int `json:"failures"`
	// Reading is whether it runs now. If that's what the file says when the eye starts, the run was
	// cut off, maybe because of what the device said.
	Reading bool `json:"reading,omitempty"`
	// Strikes is how often in a row it was too much for the device, and Good how often it has gone well since. Why says what
	// happened the last time, and Busy whether that was the device's CPU. See strain.go.
	Strikes int    `json:"strikes,omitempty"`
	Good    int    `json:"good,omitempty"`
	Why     string `json:"why,omitempty"`
	Busy    bool   `json:"busy,omitempty"`
	// Slow is how often it took too long, and Hot how often it made the CPU too busy. Being forgiven doesn't change them: they're about what
	// it takes to get it through.
	Slow int `json:"slow,omitempty"`
	Hot  int `json:"hot,omitempty"`
	// Forgiven is when the strikes were, and Mild until when it's read gently because they came back right after that, for the Again-th
	// time.
	Forgiven time.Time `json:"forgiven,omitzero"`
	Mild     time.Time `json:"mild,omitzero"`
	Again    int       `json:"again,omitempty"`
	// Quiet is in how many runs in a row the device went quiet over it. See maxQuiet.
	Quiet int `json:"quiet,omitempty"`
	// Asks is what neighbors asked for then. See portHealth.
	Asks map[string]uint32 `json:"asks,omitempty"`
}

func (h *hold) failed(now time.Time) {
	h.Reading = false
	h.Failures++
	h.At = now
	h.Until = now.Add(min(firstHold<<min(h.Failures-1, 10), maxHold))
}

// openHolds reads the file, if there's one. One that can't be read is as good as none.
func openHolds(path string) *holds {
	h := &holds{path: path, runs: map[string]*hold{}}
	if path == "" {
		return h
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the eye's own directory
	if err != nil || json.Unmarshal(raw, &h.runs) != nil || h.runs == nil {
		h.runs = map[string]*hold{}
	}
	now := time.Now()
	for key, run := range h.runs {
		switch {
		case run != nil && key == calmKey:
			if now.Sub(run.Until) > oneByOne {
				delete(h.runs, key)
			} else if run.Until.Sub(now) > calmFor { // the clock was wrong
				run.At, run.Until = now, now.Add(calmFor)
			}
		case run != nil && strings.HasSuffix(key, healthKey):
			if gone := now.Sub(run.At); gone > maxHold {
				delete(h.runs, key) // the device may not even be in the config any more
			} else if gone < 0 { // the clock was wrong
				run.At, run.Until = now, time.Time{}
			}
		case run == nil, !run.Reading && run.Quiet < maxQuiet && now.Sub(latest(run.At, run.Until)) > maxHold && now.Sub(run.Forgiven) > maxHold && now.After(run.Mild) &&
			(run.Slow == 0 || now.Sub(latest(run.At, run.Forgiven)) > slowFor):
			delete(h.runs, key) // long over
		case run.Reading:
			run.failed(now)
		case run.Until.Sub(now) > maxHold: // the clock was wrong
			run.Until = now.Add(maxHold)
		}
	}
	h.save()
	return h
}

func holdKey(device string, m envelopev1.Method) string { return device + " " + m.String() }

// healthKey is what the key of a hold ends with that says when a device was last asked how its ports are doing. That's its At, its
// Until when an eye that starts leaves it alone all the same, and besides Asks, the rest is empty.
const healthKey = " port health"

// healthOf returns when a device was last asked how its ports are doing, and what its neighbors asked for. If nobody knows, it could have
// been just now.
func (h *holds) healthOf(device string) *portHealth {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := &portHealth{at: time.Now()}
	if run := h.runs[device+healthKey]; run != nil {
		out.at, out.asks, out.until = run.At, run.Asks, run.Until
	}
	out.keep = func() { h.askedHealth(device, hold{At: out.at, Until: latest(out.rest, out.until), Asks: out.asks}) }
	return out
}

func (h *holds) askedHealth(device string, is hold) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if run := h.runs[device+healthKey]; run != nil && run.At.Equal(is.At) && run.Until.Equal(is.Until) && maps.Equal(run.Asks, is.Asks) {
		return
	}
	h.runs[device+healthKey] = &is
	h.save()
}

// of returns what's known about a method on a device. It's zero if nothing speaks against it.
func (h *holds) of(device string, m envelopev1.Method) hold {
	h.mu.Lock()
	defer h.mu.Unlock()
	if run := h.runs[holdKey(device, m)]; run != nil {
		return *run
	}
	return hold{}
}

// begin notes that a large run is in progress.
func (h *holds) begin(device string, m envelopev1.Method) {
	h.mu.Lock()
	defer h.mu.Unlock()
	run := h.runs[holdKey(device, m)]
	if run == nil {
		run = &hold{}
		h.runs[holdKey(device, m)] = run
	}
	run.Reading = true
	h.save()
}

// outcome is how a run ended, as far as it matters here.
type outcome int

const (
	wentWell outcome = iota
	brokeOff         // for a reason that has nothing to do with its size
	tooLarge
	wentQuiet
	notDone // it was left out, which says nothing about it
)

// end notes that a run has ended, and returns until when it has to wait now.
func (h *holds) end(device string, m envelopev1.Method, how outcome) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := holdKey(device, m)
	run := h.runs[key]
	switch {
	case how == notDone, run == nil && how != tooLarge && how != wentQuiet:
		return time.Time{}
	case run == nil:
		run = &hold{}
		h.runs[key] = run
	}
	switch {
	case how == tooLarge:
		run.failed(time.Now())
	case how == wentQuiet:
		run.Quiet++
		run.Reading, run.At = false, time.Now()
		run.Until = run.At.Add(firstHold)
	case how == wentWell && run.Strikes > 0 && run.Good < goodAgain-1:
		run.Good++
		run.Failures, run.Quiet, run.Reading, run.Until = 0, 0, false, time.Time{}
	case how == wentWell && run.Strikes > 0:
		*run = hold{Forgiven: time.Now(), Mild: run.Mild, Again: run.Again, Slow: run.Slow, Hot: run.Hot}
	case how != wentWell && (run.Strikes > 0 || !run.Forgiven.IsZero() || !run.Mild.IsZero()):
		run.Reading = false
	case how == wentWell && run.Failures+run.Quiet == 0 && (run.Slow > 0 || time.Since(run.Forgiven) < maxHold || time.Now().Before(run.Mild)):
		if !run.Reading {
			return time.Time{} // nothing has changed
		}
		run.Reading = false // a large run ended, even while its recovery is remembered
	case how == wentWell || run.Failures+run.Quiet == 0:
		delete(h.runs, key)
		run = &hold{}
	default:
		run.Reading = false
	}
	h.save()
	return run.Until
}

// save replaces the file. If that fails, everything still works until the eye restarts.
func (h *holds) save() { replaceFile(h.path, h.runs) }
