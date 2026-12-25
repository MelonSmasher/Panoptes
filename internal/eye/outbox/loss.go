package outbox

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// maxBroken is how many snapshots one marker can name. More can't be partly sent at the same
// time, unless something goes very wrong again and again.
const maxBroken = 256

// source is what a lost message was collected with. One of the two is set.
type source struct {
	method   envelopev1.Method
	protocol envelopev1.PassiveProtocol
}

// MissedEvents counts what didn't fit in the recorder while it waited for
// the disk. It takes one entry per protocol however long the wait.
type MissedEvents struct {
	loss  loss
	total uint64
}

// Add notes when an event was missed and what kind it was.
func (m *MissedEvents) Add(event *envelopev1.PassiveEvent) {
	m.loss.span(event.GetObservedAt().AsTime())
	m.loss.count(source{protocol: event.GetProtocol()}, 1)
	m.total++
}

// Protocols returns how many different protocols lost events.
func (m *MissedEvents) Protocols() int { return len(m.loss.messages) }

// LostEvents records the losses for the next gap marker and returns their total.
func (o *Outbox) LostEvents(m MissedEvents) uint64 {
	if m.total == 0 {
		return 0
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.owed == nil {
		o.owed = &loss{}
	}
	o.owed.span(m.loss.from, m.loss.to)
	for s, n := range m.loss.messages {
		o.owed.count(s, n)
	}
	o.finished = false
	o.dropped += m.total
	return m.total
}

// loss adds up what a gap marker says.
type loss struct {
	from, to time.Time
	messages map[source]uint64
	broken   []string
	// interrupted says that nobody knows what's in it.
	interrupted bool
}

// reason is why something was lost that never got into the outbox, or that went with it.
func (l *loss) reason() envelopev1.GapReason {
	if l.interrupted {
		return envelopev1.GapReason_GAP_REASON_INTERRUPTED
	}
	return envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE
}

func (l *loss) empty() bool { return len(l.messages) == 0 }

func (l *loss) count(s source, n uint64) {
	if l.messages == nil {
		l.messages = map[source]uint64{}
	}
	l.messages[s] += n
}

// span makes the loss cover these times. They can be in the wrong order, if the clock was set
// back between them.
func (l *loss) span(times ...time.Time) {
	for _, t := range times {
		if l.from.IsZero() || t.Before(l.from) {
			l.from = t
		}
		if l.to.IsZero() || t.After(l.to) {
			l.to = t
		}
	}
}

// add notes that an observation was lost.
func (l *loss) add(env *envelopev1.Envelope) {
	switch p := env.GetPayload().(type) {
	case *envelopev1.Envelope_Snapshot:
		h := p.Snapshot.GetHeader()
		l.count(source{method: h.GetMethod()}, 1)
		l.span(h.GetStartedAt().AsTime(), h.GetCompletedAt().AsTime())
	case *envelopev1.Envelope_Passive:
		l.count(source{protocol: p.Passive.GetProtocol()}, 1)
		l.span(p.Passive.GetObservedAt().AsTime())
	case *envelopev1.Envelope_Gap:
		l.addMarker(p.Gap)
	}
}

// addMarker takes in what an older marker says.
func (l *loss) addMarker(g *envelopev1.GapMarker) {
	l.span(g.GetLostFrom().AsTime(), g.GetLostTo().AsTime())
	for _, lost := range g.GetLosses() {
		l.count(source{lost.GetMethod(), lost.GetProtocol()}, lost.GetMessages())
	}
	l.broken = append(slices.Clone(g.GetBrokenSnapshotIds()), l.broken...)
}

func (l *loss) marker(reason envelopev1.GapReason) *envelopev1.GapMarker {
	g := &envelopev1.GapMarker{Reason: reason, LostFrom: timestamppb.New(l.from), LostTo: timestamppb.New(l.to)}
	sources := slices.SortedFunc(maps.Keys(l.messages), func(a, b source) int {
		return cmp.Or(cmp.Compare(a.method, b.method), cmp.Compare(a.protocol, b.protocol))
	})
	for _, s := range sources {
		lost := &envelopev1.GapLoss{Messages: l.messages[s]}
		if s.method != 0 {
			lost.Source = &envelopev1.GapLoss_Method{Method: s.method}
		} else {
			lost.Source = &envelopev1.GapLoss_Protocol{Protocol: s.protocol}
		}
		g.Losses = append(g.Losses, lost)
	}
	g.BrokenSnapshotIds = l.broken[max(len(l.broken)-maxBroken, 0):]
	return g
}

// unknown notes that something was lost between these times, and nobody knows what. Every
// method and protocol is in the marker then, and the counts are zero.
func (l *loss) unknown(from, to time.Time) {
	l.span(from, to)
	for n := range envelopev1.Method_name {
		if n > 0 {
			l.count(source{method: envelopev1.Method(n)}, 0)
		}
	}
	for n := range envelopev1.PassiveProtocol_name {
		if n > 0 {
			l.count(source{protocol: envelopev1.PassiveProtocol(n)}, 0)
		}
	}
}
