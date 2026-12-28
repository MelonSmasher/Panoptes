package outbox

import (
	"encoding/binary"
	"encoding/json"
	"slices"
	"sort"
	"time"

	bolt "go.etcd.io/bbolt"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/outbox/boottime"
)

// The record keeps its actual wall time. Only the interpretation for expiry
// changes. One step of the clock costs one boundary, regardless of queue size.
var ageKey = []byte("age-clock")

type ageClock struct {
	Last       boottime.Moment
	BeforeBoot uint64 // last queue key when the boot ID changed
	Steps      []step
}

type step struct {
	Through uint64
	Shift   time.Duration
	Cap     time.Time
}

// sample uses CLOCK_BOOTTIME, which includes suspend. A supplied test clock
// normally models elapsed time too, unless the test gives it a separate boot.
func (o *Outbox) sample() (boottime.Moment, error) {
	var m boottime.Moment
	if o.opts.boot != nil {
		var err error
		if m, err = o.opts.boot(); err != nil {
			return m, err
		}
	}
	m.Time = o.opts.Now().UTC()
	return m, nil
}

func (a ageClock) jump(now boottime.Moment) time.Duration {
	if now.Boot == "" || now.Boot != a.Last.Boot || now.Uptime < a.Last.Uptime {
		return 0
	}
	return now.Time.Sub(a.Last.Time) - (now.Uptime - a.Last.Uptime)
}

// advance shifts only pre-existing data. A process restart during the same
// boot still has a trusted elapsed time. A reboot leaves only the wall time.
func (t *totals) advance(q *bolt.Bucket, now boottime.Moment) {
	a := &t.clock
	k, _ := q.Cursor().First()
	if k == nil {
		*a = ageClock{Last: now}
		t.latest = time.Time{}
		return
	}
	if len(k) != 8 {
		return
	}
	first := binary.BigEndian.Uint64(k)
	for len(a.Steps) > 0 && a.Steps[0].Through < first {
		a.Steps = a.Steps[1:]
	}
	if now.Boot != a.Last.Boot {
		a.BeforeBoot = q.Sequence()
	}
	delta := a.jump(now)
	if now.Boot != "" && now.Boot == a.Last.Boot && delta.Abs() < time.Second {
		return // jitter between reading the two clocks
	}
	a.Last = now
	if delta == 0 {
		return
	}
	a.Steps = slices.Clone(a.Steps)
	// Only this boot observed the step. Preserve the earlier stamps,
	// but move their upper bounds with the correction to this boot's clock.
	if first <= a.BeforeBoot {
		t.disordered = true
		if len(a.Steps) == 0 || a.Steps[len(a.Steps)-1].Through < a.BeforeBoot {
			a.Steps = append(a.Steps, step{Through: a.BeforeBoot})
		}
	}
	if len(a.Steps) == 0 || a.Steps[len(a.Steps)-1].Through < q.Sequence() {
		a.Steps = append(a.Steps, step{Through: q.Sequence()})
	}
	for i := range a.Steps {
		if a.Steps[i].Through > a.BeforeBoot {
			a.Steps[i].Shift += delta
		}
		if !a.Steps[i].Cap.IsZero() && (delta > 0 || a.Steps[i].Through > a.BeforeBoot) {
			a.Steps[i].Cap = a.Steps[i].Cap.Add(delta)
		}
	}
	if !t.latest.IsZero() {
		t.latest = t.latest.Add(delta)
	}
}

func (a ageClock) save(meta *bolt.Bucket) error {
	data, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return meta.Put(ageKey, data)
}

func (a ageClock) boundary(key uint64) step {
	i := sort.Search(len(a.Steps), func(i int) bool { return a.Steps[i].Through >= key })
	if i < len(a.Steps) {
		return a.Steps[i]
	}
	return step{}
}

func (a ageClock) added(m Message) time.Time {
	if m.Kind == envelopev1.Kind_KIND_GAP {
		return m.Added
	}
	s := a.boundary(m.key)
	at := m.Added.Add(s.Shift)
	if !s.Cap.IsZero() && at.After(s.Cap) {
		return s.Cap
	}
	return at
}

// orderTimes is only needed for older files, a reboot with a wrong clock,
// or a backwards step smaller than our sampling tolerance. An insertion
// cannot be later than the next one, or now. Walk backwards, recording
// contiguous spans with the same bound. No queue pages are rewritten.
func (c *change) orderTimes(now time.Time) error {
	until := now
	var steps []step
	c.latest, c.disordered = time.Time{}, false
	cur := c.queue.Cursor()
	for k, v := c.last(cur); k != nil; k, v = cur.Prev() {
		m, err := decode(k, v)
		if err != nil {
			return err
		}
		if m.Kind == envelopev1.Kind_KIND_GAP {
			continue
		}
		s := c.clock.boundary(m.key)
		if at := c.clock.added(m); at.After(until) {
			s.Cap = until
		} else {
			until = at
		}
		if c.latest.IsZero() {
			c.latest = until
		}
		if n := len(steps); n == 0 || steps[n-1].Shift != s.Shift || !steps[n-1].Cap.Equal(s.Cap) ||
			m.key <= c.clock.BeforeBoot && steps[n-1].Through > c.clock.BeforeBoot {
			s.Through = m.key
			steps = append(steps, s)
		}
	}
	slices.Reverse(steps)
	c.clock.Steps = steps
	return nil
}
