package indexer

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"sync"
)

// memory is a Source that's kept in memory, and changes the way the database does: with a
// new version each time, all at once.
type memory struct {
	mu      sync.Mutex
	devices map[Key]Device
	gaps    map[Key]Gap
}

func newMemory() *memory { return &memory{devices: map[Key]Device{}} }

// change changes a device, or adds it, and returns the new version. edit must replace
// slices, not write to them.
func (m *memory) change(k Key, edit func(*Device)) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.devices[k]
	d.Key = k
	d.Version++
	edit(&d)
	m.devices[k] = d
	return d.Version
}

// forget removes a device without a trace, as restoring an old backup does.
func (m *memory) forget(k Key) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.devices, k)
}

func (m *memory) Devices(_ context.Context, keys []Key) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Device
	for _, k := range keys {
		if d, ok := m.devices[k]; ok {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memory) Page(_ context.Context, after Key, limit int) ([]Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	order := func(a, b Key) int { return cmp.Or(cmp.Compare(a.OrgID, b.OrgID), cmp.Compare(a.DeviceID, b.DeviceID)) }
	var out []Device
	for _, k := range slices.SortedFunc(maps.Keys(m.devices), order) {
		if d := m.devices[k]; order(k, after) > 0 && !d.Gone && len(out) < limit {
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *memory) Current(ctx context.Context, after Key, limit int) ([]State, error) {
	devices, err := m.Page(ctx, after, limit)
	var out []State
	for _, d := range devices {
		out = append(out, d.State)
	}
	return out, err
}

func (m *memory) PutGaps(_ context.Context, gaps []Gap) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.gaps == nil {
		m.gaps = map[Key]Gap{}
	}
	for _, g := range gaps {
		delete(m.gaps, g.Key)
		if g.Lacks != Nothing {
			m.gaps[g.Key] = g
		}
	}
	return nil
}

func (m *memory) States(ctx context.Context, keys []Key) ([]State, error) {
	devices, err := m.Devices(ctx, keys)
	var out []State
	for _, d := range devices {
		out = append(out, d.State)
	}
	return out, err
}
