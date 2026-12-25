package eye

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// askedAnHour is how often an address is asked for its SNMPv3 engine within latelyFor, whatever happens: configs that
	// change all the time, or an eye that ends again and again in the middle.
	askedAnHour = 2
	latelyFor   = time.Hour
	// stretch is how many addresses are noted at a time. That's before they're asked, so after a crash, up to
	// this many count as asked that weren't. One at a time would be 50 writes a second for the eye's disk.
	stretch = 128
)

// lately remembers whom the eye has asked in the last hour, over a restart too. nil: it has no limit.
type lately struct {
	// path is its file: a line for each note. Without one, it only remembers for as long as it runs.
	path string

	mu     sync.Mutex
	file   *os.File
	notes  []latelyNote
	tidied time.Time
	asked  map[latelyAt][]question
}

// question is one that has gone out, or that was announced before the eye ended, and then nobody knows.
type question struct {
	at   time.Time
	sent bool
}

type latelyAt struct {
	space string
	ip    netip.Addr
}

// span is a stretch of addresses, with the first and the last.
type span [2]netip.Addr

func (s span) contains(ip netip.Addr) bool { return !ip.Less(s[0]) && !s[1].Less(ip) }

// latelyNote says that some addresses are about to be asked.
type latelyNote struct {
	At    time.Time `json:"at"`
	Space string    `json:"space"`
	Spans []span    `json:"spans"`
}

func recent(at, now time.Time) bool { // also if the clock was set back in between
	d := now.Sub(at)
	return d > -latelyFor && d < latelyFor
}

// openLately reads what's in the file. A line that a power cut has left half written is as good as none: nothing was sent
// before it was whole.
func openLately(path string, now time.Time) *lately {
	l := &lately{path: path, asked: map[latelyAt][]question{}}
	if raw, err := os.ReadFile(path); err == nil { //nolint:gosec // the eye's own directory
		lines := bufio.NewScanner(bytes.NewReader(raw))
		lines.Buffer(nil, 1<<20)
		for lines.Scan() {
			var n latelyNote
			if json.Unmarshal(lines.Bytes(), &n) != nil || !recent(n.At, now) {
				continue
			}
			l.notes = append(l.notes, n)
			for _, s := range n.Spans {
				if !s[0].Is4() || !s[1].Is4() {
					continue
				}
				for ip := s[0]; s.contains(ip); ip = ip.Next() {
					at := latelyAt{n.Space, ip}
					l.asked[at] = append(l.asked[at], question{at: n.At})
				}
			}
		}
	}
	return l
}

// enough says that an address was asked as often as it gets for now, and whether that's certain.
func (l *lately) enough(space string, ip netip.Addr, now time.Time) (enough, really bool) {
	if l == nil {
		return false, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, q := range l.asked[latelyAt{space, ip}] {
		if recent(q.at, now) {
			n++
			really = really || q.sent
		}
	}
	return n >= askedAnHour, really
}

// note counts a question that's about to go out.
func (l *lately) note(space string, ip netip.Addr, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	at := latelyAt{space, ip}
	l.asked[at] = append(l.asked[at], question{now, true})
}

// announce writes down that some addresses are about to be asked. If that fails, they mustn't be.
func (l *lately) announce(space string, spans []span, now time.Time) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.notes = append(l.notes, latelyNote{now, space, spans})
	if l.file == nil || now.Sub(l.tidied) >= latelyFor || now.Before(l.tidied) {
		return l.tidy(now)
	}
	line, err := json.Marshal(l.notes[len(l.notes)-1])
	if err == nil {
		_, err = l.file.Write(append(line, '\n'))
	}
	if err = errors.Join(err, l.file.Sync()); err != nil {
		_ = l.file.Close()
		l.file = nil // it's written anew next time
		return fmt.Errorf("remembering who was asked: %w", err)
	}
	return nil
}

// tidy forgets what's old, and writes the file anew.
func (l *lately) tidy(now time.Time) error {
	kept := l.notes[:0]
	for _, n := range l.notes {
		if recent(n.At, now) {
			kept = append(kept, n)
		}
	}
	l.notes = kept
	for at, all := range l.asked {
		if !recent(all[len(all)-1].at, now) {
			delete(l.asked, at)
		}
	}
	if l.path == "" {
		return nil
	}
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
	var all bytes.Buffer
	for _, n := range l.notes {
		line, err := json.Marshal(n)
		if err != nil {
			return fmt.Errorf("remembering who was asked: %w", err)
		}
		all.Write(append(line, '\n'))
	}
	f, err := os.CreateTemp(filepath.Dir(l.path), "."+filepath.Base(l.path)+".*")
	if err != nil {
		return fmt.Errorf("remembering who was asked: %w", err)
	}
	_, err = f.Write(all.Bytes())
	if err = errors.Join(err, f.Sync()); err == nil {
		err = os.Rename(f.Name(), l.path)
	}
	if err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return fmt.Errorf("remembering who was asked: %w", err)
	}
	l.file, l.tidied = f, now // the next lines go behind these
	return nil
}
