//go:build integration

package api

import (
	"encoding/csv"
	"slices"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// Devices that call themselves the same can be told apart wherever they're listed, and are found by the same searches
// as ever.
func TestIntegrationPhonesOfTheSameName(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	var docs []indexer.Device
	add := func(id, mac, source, name string) {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, mac, id)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, $2, $3, $4, $4)`, id, source, name, noon)
		docs = append(docs, searchable("acme", id, time.Hour, func(d *indexer.Device) {
			d.MACs, d.Names = []string{mac}, []indexer.Name{{Name: name, Source: source, LastSeen: noon}}
		}))
	}
	add("a", "da:a1:19:91:3f:a2", "dhcp", "iPhone")
	add("b", "da:a1:19:00:53:07", "dhcp", "iPhone")
	add("c", "da:a1:19:00:53:08", "user", "iPhone") // that's what somebody wants it to be called
	add("d", "da:a1:19:00:53:09", "dhcp", "Annas-iPhone")
	x.store(docs...)
	want := []string{"iPhone ·91:3f:a2", "iPhone ·00:53:07", "iPhone", "Annas-iPhone"}
	b := f.as("acme-member")

	resp, ids := b.find(&apiv1.SearchRequest{})
	var names []string
	for _, h := range resp.GetHits() {
		names = append(names, h.GetName())
	}
	if ids != "a b c d" || !slices.Equal(names, want) {
		t.Errorf("a search finds %s, called %q", ids, names)
	}
	for query, found := range map[string]string{"hostname:iphone": "a b c", "-hostname:iphone": "d", `hostname:"iPhone ·91:3f:a2"`: ""} {
		if _, ids := b.find(&apiv1.SearchRequest{Query: query}); ids != found {
			t.Errorf("%s finds %q, want %q", query, ids, found)
		}
	}

	rows, err := csv.NewReader(strings.NewReader(b.file("", "csv", "device"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	name, hostname := slices.Index(deviceColumns, "name"), slices.Index(deviceColumns, "hostname")
	for i, plain := range []string{"iPhone", "iPhone", "iPhone", "Annas-iPhone"} {
		if row := rows[i+1]; row[name] != want[i] || row[hostname] != plain {
			t.Errorf("the file calls it %q, with the hostname %q", row[name], row[hostname])
		}
	}
	if file := b.file("", "json", "device"); !strings.Contains(file, `"name":"iPhone ·91:3f:a2"`) || !strings.Contains(file, `"hostname":["iPhone"]`) {
		t.Errorf("the JSON file has %s", file)
	}

	for i, id := range []string{"a", "b", "c", "d"} {
		d := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: id}).GetDevice()
		if d.GetName() != want[i] {
			t.Errorf("the page of %s calls it %q, want %q", id, d.GetName(), want[i])
		}
		if own := d.GetHostnames()[0].GetName(); own != []string{"iPhone", "iPhone", "iPhone", "Annas-iPhone"}[i] {
			t.Errorf("the page of %s says that it calls itself %q", id, own)
		}
	}
}
