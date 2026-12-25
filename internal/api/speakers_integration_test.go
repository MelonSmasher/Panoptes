//go:build integration

package api

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A router that answers for others, and one that repeats what it hears. Their pages say so, and so does that of
// the eye which noticed it.
func TestIntegrationWhoSpeaksForOthers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const router, bridge = "00:00:5e:00:53:01", "02:00:5e:00:53:02"
	flag := func(org, space, kind, mac, eye, target string, addresses int, last time.Time) {
		f.exec(`INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
			org, space, kind, mac, eye, target, addresses, noon.Add(-48*time.Hour), last)
	}
	for _, org := range []string{"other", "acme"} {
		f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ($1, 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan10')`, org)
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, 'west', 'hq', 'West', 'lan')`, org)
		for _, id := range []string{"router", "bridge", "same", "host"} {
			f.device(org, id, "active")
		}
		// The bridge's address is made up, so it only means something within its address space.
		f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ($1, $2, '', 'router', ''), ($1, $3, 'lab', 'bridge', ''), ($1, $3, 'lan', 'same', '')`, org, router, bridge)
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ($1, 'router', 'user', $2, '', $3, $3)`, org, org+" router", noon)
		flag(org, "lan", "proxy_arp", router, "east", "office", 40, noon.Add(-time.Hour))
		flag(org, "lab", "proxy_arp", router, "west", "gone", 16, noon.Add(-30*24*time.Hour)) // nobody has swept it since
		flag(org, "lab", "reflector", bridge, "east", "vlan20", 3, noon.Add(-2*time.Hour))
		flag(org, "lan", "reflector", router, "east", "vlan10", 1, noon.Add(-24*time.Hour)) // it has stopped
		flag(org, "lan", "reflector", "00:00:5e:00:53:99", "east", "vlan10", 1, noon.Add(-3*time.Hour))
	}
	named := func(id, name string) *apiv1.Named { return &apiv1.Named{Id: id, Name: name} }
	lan, lab, east, west := named("lan", "acme LAN"), named("lab", "acme Lab"), named("east", "acme East"), named("west", "West")
	since := at(48 * time.Hour)
	answers := &apiv1.SpeaksForOthers{How: apiv1.SpeaksForOthers_HOW_ANSWERS_ARP, Device: named("router", "acme router"), Mac: router, AddressSpace: lan, Eye: east, Range: "192.0.2.0/24", Addresses: 40, Since: since, LastAt: at(time.Hour)}
	long := &apiv1.SpeaksForOthers{How: apiv1.SpeaksForOthers_HOW_ANSWERS_ARP, Device: named("router", "acme router"), Mac: router, AddressSpace: lab, Eye: west, Addresses: 16, Since: since, LastAt: at(30 * 24 * time.Hour)}
	repeats := &apiv1.SpeaksForOthers{How: apiv1.SpeaksForOthers_HOW_REPEATS, Device: named("bridge", bridge), Mac: bridge, AddressSpace: lab, Eye: east, Interface: "vlan20", Since: since, LastAt: at(2 * time.Hour)}
	unknown := &apiv1.SpeaksForOthers{How: apiv1.SpeaksForOthers_HOW_REPEATS, Mac: "00:00:5e:00:53:99", AddressSpace: lan, Eye: east, Interface: "vlan10", Since: since, LastAt: at(3 * time.Hour)}

	check := func(what string, got, want []*apiv1.SpeaksForOthers) {
		t.Helper()
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	b := f.as("acme-admin")
	for id, want := range map[string][]*apiv1.SpeaksForOthers{"router": {answers, long}, "bridge": {repeats}, "same": nil, "host": nil} {
		d, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		check(id, d.GetSpeaksForOthers(), want)
	}
	check("East", b.eye("east").GetSpeaksForOthers(), []*apiv1.SpeaksForOthers{answers, repeats, unknown})
	check("West", b.eye("west").GetSpeaksForOthers(), []*apiv1.SpeaksForOthers{long})

	// Whoever makes up a new address for each announcement doesn't make the page endless.
	for n := range 2 * maxSpeakers {
		flag("acme", "lan", "reflector", fmt.Sprintf("02:00:00:00:00:%02x", n), "west", "vlan10", 1, noon)
	}
	if got := b.eye("west").GetSpeaksForOthers(); len(got) != maxSpeakers {
		t.Errorf("West has %d of them", len(got))
	}
}

// Two devices have the same MAC, one in the lab and the other one everywhere else, as after a split by hand. Each
// page only tells what was noticed about its own, and the eye's page names each machine once.
func TestIntegrationWhoSpeaksForOthersAfterASplit(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	const mac = "00:00:5e:00:53:01"
	for _, id := range []string{"original", "clone"} {
		f.device("acme", id, "active")
	}
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor) VALUES ('acme', $1, '', 'original', ''), ('acme', $1, 'lab', 'clone', '')`, mac)
	b := f.as("acme-admin")
	// told is who's named, and in which address space.
	told := func(list []*apiv1.SpeaksForOthers) (all []string) {
		for _, s := range list {
			all = append(all, s.GetDevice().GetId()+" in "+s.GetAddressSpace().GetId())
		}
		return all
	}
	check := func(original, clone, eye []string) {
		t.Helper()
		for id, want := range map[string][]string{"original": original, "clone": clone} {
			d, err := b.device(id)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, told(d.GetSpeaksForOthers())); diff != "" {
				t.Errorf("%s (-want +got):\n%s", id, diff)
			}
		}
		if diff := cmp.Diff(eye, told(b.eye("east").GetSpeaksForOthers())); diff != "" {
			t.Errorf("East (-want +got):\n%s", diff)
		}
	}
	flag := func(space string, last time.Time) {
		f.exec(`INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen) VALUES ('acme', $1, 'reflector', $2, 'east', 'vlan10', 1, $3, $3)`, space, mac, last)
	}
	flag("lab", noon.Add(-time.Hour))
	check(nil, []string{"clone in lab"}, []string{"clone in lab"})
	flag("lan", noon.Add(-2*time.Hour))
	check([]string{"original in lan"}, []string{"clone in lab"}, []string{"clone in lab", "original in lan"})
}
