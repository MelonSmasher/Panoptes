package vulns

import (
	"strconv"
	"testing"
)

// A full row followed by a short row must keep the parts of the two
// devices separate, including the final version at the per-device limit.
func TestUpdateRowPartsAtLimit(t *testing.T) {
	t.Parallel()
	all := map[updateKey]*gathered{}
	devices := []struct {
		id    string
		count int
	}{{"full", mostOnDevice}, {"one", 1}}
	for _, device := range devices {
		id, count := device.id, device.count
		d := &foundDevice{id: id}
		for i := range count {
			d.software = append(d.software, &deviceSoftware{product: "Example", version: strconv.Itoa(i)})
		}
		gather(all, d, make([]Remedy, count))
	}
	if len(all) != 1 {
		t.Fatalf("got %d rows, want 1", len(all))
	}
	for _, g := range all {
		if len(g.devices) != 2 || len(g.parts) != mostOnDevice {
			t.Fatalf("got %d devices and %d parts", len(g.devices), len(g.parts))
		}
		for _, device := range devices {
			id, count := device.id, device.count
			row := g.devices[id]
			if row == nil || len(row.parts) != count || row.parts[count-1].version != strconv.Itoa(count-1) {
				t.Errorf("%s: wrong parts: %+v", id, row)
			}
		}
	}
}
