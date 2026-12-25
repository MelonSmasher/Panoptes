//go:build integration

package inventory

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// An eye listens where its collectors work, and a switch does while it's read regularly.
func TestIntegrationWatches(t *testing.T) {
	t.Parallel()
	app := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, app)
	must(t, app, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'sw1', 'core-1', '192.0.2.1', 'hq', 'lan', 'east')`)
	start := time.Now().UTC().Add(-20 * time.Hour).Truncate(time.Hour)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	must(t, app, `INSERT INTO infrastructure_watches (org_id, infrastructure_device_id, method, watched_from, watched_until, pause) VALUES
		('acme', 'sw1', 'snmp_fdb', $1, $2, '5 minutes'), ('acme', 'sw1', 'snmp_fdb', $3, $4, '5 minutes'), ('acme', 'sw1', 'snmp_addresses', $1, $4, '1 hour')`, at(0), at(15), at(60), at(180))
	must(t, app, `INSERT INTO eye_watches (org_id, eye_id, method, watched_from, watched_until) VALUES ('acme', 'east', 'arp', $1, $2)`, at(0), at(90))
	must(t, app, `INSERT INTO eye_watches (org_id, eye_id, method, range_id, address_space_id, cidr, watched_from, watched_until)
		VALUES ('acme', 'east', 'mdns', 'office', 'lan', '192.0.2.0/24', $1, $2)`, at(0), at(60))

	// What answered on the range's link shows which IPv6 network is there. One that's on two links, or
	// on another one, says nothing.
	must(t, app, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan30')`)
	must(t, app, `INSERT INTO address_links (org_id, address_space_id, ip, link, answered_at) VALUES
		('acme', 'lan', '2001:db8:0:1::1', 'net 192.0.2.0/24', $1), ('acme', 'lan', '2001:db8:0:1::2', 'net 192.0.2.0/24', $1),
		('acme', 'lan', '2001:db8:0:2::1', 'net 192.0.2.0/24', $1), ('acme', 'lan', '2001:db8:0:2::2', 'east/vlan31', $1),
		('acme', 'lan', '2001:db8:0:3::1', 'east/vlan31', $1), ('acme', 'lan', '10.0.0.1', 'net 192.0.2.0/24', $1)`, at(50))

	var got []string
	if err := New(dbtest.AppOf(app), Config{}).Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		list, err := tx.Absence(at(60)).Watches(ctx, "acme", at(30))
		for _, w := range list {
			text := fmt.Sprintf("%s %s %d-%d", w.Reporter, w.Method, int(w.From.Sub(start).Minutes()), int(w.Until.Sub(start).Minutes()))
			if w.Space != "" || w.Prefix.IsValid() {
				text += fmt.Sprintf(" in %s %s", w.Space, w.Prefix)
			}
			got = append(got, text)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []string{"east arp 0-90", "east mdns 0-60 in lan 192.0.2.0/24", "east mdns 0-60 in lan 2001:db8:0:1::/64", "sw1 snmp_addresses 0-180", "sw1 snmp_fdb 60-180"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}
