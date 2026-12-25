package mdns

// NewSmallTracker returns a tracker that has room for limit bytes.
func NewSmallTracker(limit int) *Tracker { return newTracker(limit) }

// Size returns what the tracker's records cost, and how many things it remembers in all.
func (t *Tracker) Size() (cost, entries int) {
	entries = len(t.due) + len(t.hosts) + len(t.sets) + len(t.senders)
	for _, set := range t.sets {
		entries += len(set.records)
	}
	return t.all.size, entries
}
