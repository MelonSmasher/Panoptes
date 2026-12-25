package eye

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// forgetAsked is how long it's remembered when a network was asked that isn't in the config any more.
const forgetAsked = 30 * 24 * time.Hour

// askLog remembers when each network was last asked, over a restart too. Otherwise an eye that restarts again and
// again would ask all of them each time.
type askLog struct {
	// path is its file. Without one, it only remembers for as long as it runs.
	path string

	mu   sync.Mutex
	runs map[string]askRun
}

// askRun is the last run in a network.
type askRun struct {
	Space   string       `json:"space"`
	Prefix  netip.Prefix `json:"prefix"`
	Started time.Time    `json:"started"`
	// Cut is how many runs in a row didn't get to the end. One in progress counts, until it's there.
	Cut int `json:"cut,omitempty"`
	// Until is when the next one may start after that.
	Until time.Time `json:"until,omitzero"`
	// LookIn is the network that it was a look in, if only some of its addresses were asked.
	LookIn string `json:"look_in,omitempty"`
}

// openAskLog reads the file, if there's one. One that can't be read is as good as none.
func openAskLog(path string) *askLog {
	l := &askLog{path: path}
	if raw, err := os.ReadFile(path); err != nil || json.Unmarshal(raw, &l.runs) != nil { //nolint:gosec // the eye's own directory
		l.runs = nil
	}
	return l
}

// next returns when a network may be asked again. For one that never was, that's the zero time.
func (l *askLog) next(n asked, now time.Time) time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.runs[n.key()]
	if !ok || r.Space != n.Space || r.Prefix != n.Prefix {
		return time.Time{}
	}
	at := r.Started.Add(n.Every)
	if r.Cut > 0 && r.Until.Before(at) {
		at = r.Until
	}
	if latest := now.Add(n.Every); at.After(latest) {
		return latest // the clock was wrong
	}
	return at
}

// begin notes that a run starts. Without that, there mustn't be one.
func (l *askLog) begin(n asked, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.runs[n.key()]
	if r.Space != n.Space || r.Prefix != n.Prefix {
		r = askRun{Space: n.Space, Prefix: n.Prefix}
	}
	r.Started = now
	r.Cut++
	r.Until = now.Add(afterCut(r.Cut))
	if n.Look != "" {
		r.LookIn = n.ID
		for key, o := range l.runs { // the config had that one before, and won't have it again
			if o.LookIn == n.ID && key != n.key() {
				delete(l.runs, key)
			}
		}
	}
	return l.put(n.key(), r, now)
}

// end notes how the run that began last has ended.
func (l *askLog) end(n asked, complete bool, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := l.runs[n.key()]
	if r.Until = now.Add(afterCut(r.Cut)); complete {
		r.Cut, r.Until = 0, time.Time{}
	}
	return l.put(n.key(), r, now)
}

// afterCut is how long to wait after so many runs in a row that didn't get to the end: each time twice as long. A run
// starts with the first address again, so those would be asked much more often than the others.
func afterCut(times int) time.Duration { return soon << min(max(times, 1)-1, 14) }

func (l *askLog) put(id string, r askRun, now time.Time) error {
	if l.runs == nil {
		l.runs = map[string]askRun{}
	}
	l.runs[id] = r
	for id, r := range l.runs {
		if now.Sub(r.Started) > forgetAsked {
			delete(l.runs, id)
		}
	}
	if l.path == "" {
		return nil
	}
	raw, err := json.Marshal(l.runs)
	if err != nil {
		return fmt.Errorf("remembering when a network was asked: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), "."+filepath.Base(l.path)+".*")
	if err != nil {
		return fmt.Errorf("remembering when a network was asked: %w", err)
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails once it's been renamed
	_, err = f.Write(append(raw, '\n'))
	// Without that, a power cut could leave an empty file, and everybody would be asked again.
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), l.path)
	}
	if err != nil {
		return fmt.Errorf("remembering when a network was asked: %w", err)
	}
	return nil
}
