//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// heard has an eye's last heartbeat arrive so long before noon.
func (f *fixture) heard(org, eye string, ago time.Duration) {
	f.t.Helper()
	f.exec(`INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, heartbeat) VALUES ($1, $2, $3, $3, 'ok', '')
		ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = EXCLUDED.received_at`, org, eye, noon.Add(-ago))
}

// looked has an eye look with a method until so long before noon: everywhere, or only at one range.
func (f *fixture) looked(org, eye, method, rng, cidr string, ago time.Duration) {
	f.t.Helper()
	f.exec(`DELETE FROM eye_watches WHERE org_id = $1 AND eye_id = $2 AND method = $3 AND range_id = $4`, org, eye, method, rng)
	f.exec(`INSERT INTO eye_watches (org_id, eye_id, method, range_id, address_space_id, cidr, watched_from, watched_until)
		VALUES ($1, $2, $3, $4, CASE $4 WHEN '' THEN NULL ELSE 'lan' END, nullif($5, '')::cidr, $6, $7)`, org, eye, method, rng, cidr, noon.Add(-30*time.Hour), noon.Add(-ago))
}

func unwatched(since time.Duration, watchers ...*apiv1.NotWatched_Watcher) *apiv1.NotWatched {
	return &apiv1.NotWatched{Since: at(since), Watchers: watchers}
}

func watcher(id, name string, offline bool) *apiv1.NotWatched_Watcher {
	return &apiv1.NotWatched_Watcher{Who: &apiv1.Named{Id: id, Name: name}, Offline: offline}
}

// While nobody looks at a range, nothing in it is known to be there or gone, and the page has to say so.
func TestIntegrationWhoWatchesARange(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const office = "192.0.2.0/27"
	f.ranged("acme", "office", "lan", office, "eth0")
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'branch', 'hq', 'lan', 'east', 'routed', '198.51.100.0/24', '198.51.100.1')`)
	f.exec(`INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', 'east', 'U' || repeat('A', 55), 'X' || repeat('A', 55), $1)`, noon.Add(-90*time.Hour))
	// Another organization's eye of the same name is at work, which says nothing about this one.
	f.heard("other", "east", 0)
	f.looked("other", "east", "arp_sweep", "", "", 0)
	b := f.as("acme-member")
	check := func(what string, wantOffice, wantBranch *apiv1.NotWatched, offline ...*apiv1.OfflineEye) {
		t.Helper()
		got := b.occupancy()
		by := map[string]*apiv1.NotWatched{}
		for _, r := range got.GetRanges() {
			by[r.GetRangeId()] = r.GetNotWatched()
		}
		if diff := cmp.Diff(map[string]*apiv1.NotWatched{"office": wantOffice, "branch": wantBranch}, by, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
		if diff := cmp.Diff(offline, got.GetOfflineEyes(), protocmp.Transform()); diff != "" {
			t.Errorf("%s: eyes that are offline (-want +got):\n%s", what, diff)
		}
	}
	running, off := watcher("east", "acme East", false), watcher("east", "acme East", true)

	never := &apiv1.NotWatched{Watchers: []*apiv1.NotWatched_Watcher{off}}
	check("an eye that was never heard from", never, never)

	f.heard("acme", "east", time.Minute)
	f.looked("acme", "east", "arp_sweep", "", "", 2*time.Minute)
	f.looked("acme", "east", "ip_sweep", "", "", 2*time.Minute)
	check("an eye at work", nil, nil)

	f.looked("acme", "east", "ip_sweep", "", "", 26*time.Hour)
	check("the anchor doesn't answer", nil, unwatched(26*time.Hour, running))

	f.looked("acme", "east", "arp_sweep", "", "", 6*time.Minute)
	f.looked("acme", "east", "mdns", "", "", 0)
	check("it doesn't sweep, but listens", nil, unwatched(26*time.Hour, running))

	f.looked("acme", "east", "mdns", "", "", 6*time.Minute)
	check("its guard isn't in place", unwatched(6*time.Minute, running), unwatched(26*time.Hour, running))

	f.looked("acme", "east", "arp_sweep", "office", office, time.Minute)
	check("only that range works", nil, unwatched(26*time.Hour, running))

	// Its watches still look young, because they end when it was last heard.
	f.heard("acme", "east", 3*time.Minute)
	f.looked("acme", "east", "arp_sweep", "office", office, 3*time.Minute)
	gone := &apiv1.OfflineEye{Eye: &apiv1.Named{Id: "east", Name: "acme East"}, Site: &apiv1.Named{Id: "hq", Name: "acme HQ"}, LastHeardAt: at(3 * time.Minute)}
	check("an eye that's offline", unwatched(3*time.Minute, off), unwatched(26*time.Hour, off), gone)

	// Somebody else looks at the same network.
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface, created_at) VALUES ('acme', 'office-too', 'hq', 'lan', 'west', 'attached', $1::text::cidr, 'eth0', now() + interval '1 hour')`, office)
	f.heard("acme", "west", 0)
	f.looked("acme", "west", "arp_sweep", "", "", 0)
	check("another eye is there", nil, unwatched(26*time.Hour, off), gone)
	f.heard("acme", "west", time.Hour)
	f.looked("acme", "west", "arp_sweep", "", "", time.Hour)
	check("both are offline", unwatched(3*time.Minute, off, watcher("west", "West", true)), unwatched(26*time.Hour, off), gone)

	f.exec(`UPDATE eye_keys SET revoked_at = $1 WHERE org_id = 'acme'`, noon)
	check("somebody shut the eye out, so nobody expects to hear it", unwatched(3*time.Minute, off, watcher("west", "West", true)), unwatched(26*time.Hour, off))
}

// A device that nobody looks for any more still counts as here. Its page can't call that so.
func TestIntegrationWhoWatchesADevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "nas", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id) VALUES ('acme', 'core', 'hq', 'lan', 'core-1', '192.0.2.1', 'east')`)
	f.bind("acme", "nas", "lan", "192.0.2.9", noon.Add(-90*time.Hour), "", time.Time{})
	f.bind("acme", "nas", "lan", "192.0.2.7", noon.Add(-90*time.Hour), "absent", noon.Add(-80*time.Hour))
	saw := func(sources string) {
		f.exec(`UPDATE bindings SET sources = $1::text::jsonb WHERE org_id = 'acme' AND closed_at IS NULL`, sources)
	}
	at := func(ago time.Duration) string { return noon.Add(-ago).Format(time.RFC3339) }
	b := f.as("acme-member")
	check := func(what string, want *apiv1.NotWatched) {
		t.Helper()
		d, err := b.device("nas")
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, d.GetNotWatched(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
		// A search says the same of it, whoever else it finds.
		hits := []*apiv1.Hit{{DeviceId: "unseen", Status: apiv1.Status_STATUS_ACTIVE}, {DeviceId: "nas", Status: d.GetStatus(), LastSeenAt: d.GetLastSeenAt()}}
		if err := f.srv.unwatchedHits(t.Context(), "acme", hits); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, hits[1].GetNotWatched(), protocmp.Transform()); diff != "" || hits[0].GetNotWatched() != nil {
			t.Errorf("%s, in a search (-want +got):\n%s", what, diff)
		}
	}
	east := func(offline bool) *apiv1.NotWatched_Watcher { return watcher("east", "acme East", offline) }
	core := func(offline bool) *apiv1.NotWatched_Watcher { return watcher("core", "core-1", offline) }

	f.heard("acme", "east", 0)
	f.looked("acme", "east", "arp_sweep", "", "", time.Minute)
	check("an eye at work", nil)

	f.looked("acme", "east", "arp_sweep", "", "", 3*time.Hour)
	f.looked("acme", "east", "dhcp", "", "", 0)
	check("the sweep that found it fails, and it wasn't seen in any other way", unwatched(3*time.Hour, east(false)))
	f.looked("acme", "east", "arp_sweep", "yard", "198.51.100.0/24", 0)
	check("it only works somewhere else", unwatched(3*time.Hour, east(false)))
	f.looked("acme", "east", "arp_sweep", "office", "192.0.2.0/24", 0)
	check("it works right there", nil)
	f.exec(`DELETE FROM eye_watches WHERE range_id <> ''`)

	f.heard("acme", "east", 3*time.Hour)
	check("the eye is offline", unwatched(3*time.Hour, east(true)))

	// A router saw it too. One reading in a while is enough of that.
	saw(`[{"method": "arp_sweep", "reporter": "east", "first": "` + at(90*time.Hour) + `", "last": "` + at(0) + `"},
		{"method": "snmp_arp", "reporter": "core", "first": "` + at(90*time.Hour) + `", "last": "` + at(30*time.Minute) + `"}]`)
	f.exec(`INSERT INTO infrastructure_watches (org_id, infrastructure_device_id, method, address_space_id, watched_from, watched_until, pause) VALUES ('acme', 'core', 'snmp_arp', 'lan', $1, $2, '20 minutes')`,
		noon.Add(-90*time.Hour), noon.Add(-40*time.Minute))
	check("the eye that reads it is offline too", unwatched(40*time.Minute, east(true), core(true)))
	f.heard("acme", "east", 0)
	check("a router that's read every 20 minutes", nil)
	f.exec(`UPDATE infrastructure_watches SET watched_until = $1`, noon.Add(-51*time.Minute))
	check("it isn't read any more", unwatched(51*time.Minute, east(false), core(false)))
	saw(`[{"method": "arp_sweep", "reporter": "east", "first": "` + at(90*time.Hour) + `", "last": "` + at(70*time.Minute) + `"},
		{"method": "snmp_arp", "reporter": "core", "first": "` + at(90*time.Hour) + `", "last": "` + at(5*time.Minute) + `"}]`)
	check("the eye saw it long before the router did, so it's not the one to ask", unwatched(51*time.Minute, core(false)))

	f.exec(`UPDATE devices SET status = 'stale'`)
	check("somebody has looked, and it wasn't there", nil)
}

// What a search finds says so without anybody asking for it.
func TestIntegrationASearchSaysWhoLooks(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "nas", "active")
	f.bind("acme", "nas", "lan", "192.0.2.9", noon.Add(-90*time.Hour), "", time.Time{})
	f.exec(`UPDATE bindings SET sources = jsonb_build_array(jsonb_build_object('method', 'arp_sweep', 'reporter', 'east', 'first', $1::timestamptz, 'last', $1::timestamptz))`, noon.Add(-3*time.Hour))
	f.heard("acme", "east", 3*time.Hour)
	f.looked("acme", "east", "arp_sweep", "", "", 3*time.Hour)
	f.indexed(x, "acme", "nas")
	r, err := f.as("acme-member").search().Search(t.Context(), connect.NewRequest(&apiv1.SearchRequest{Query: "status:active,stale"}))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(r.Msg.GetHits()); n != 1 {
		t.Fatalf("found %d devices, want 1", n)
	}
	if diff := cmp.Diff(unwatched(3*time.Hour, watcher("east", "acme East", true)), r.Msg.GetHits()[0].GetNotWatched(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}
