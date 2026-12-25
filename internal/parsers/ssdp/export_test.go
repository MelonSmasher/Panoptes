package ssdp

// NewSmallTracker returns a tracker that has room for limit bytes.
func NewSmallTracker(limit int) *Tracker { return newTracker(limit) }

// Size returns what the tracker's entries cost, and how many there are.
func (t *Tracker) Size() (cost, entries int) { return t.size, len(t.services) + len(t.goodbyes) }
