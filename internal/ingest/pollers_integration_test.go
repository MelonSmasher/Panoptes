//go:build integration

package ingest

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// earshot notes the commands that the role sends.
type earshot struct {
	mu   sync.Mutex
	list []string
	err  error
}

func (l *earshot) tell(org, eye string, c *eyev1.Command) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := c.GetAfterSweep()
	prefix, _ := prefixOf(s.GetPrefix())
	text := fmt.Sprintf("%s/%s: %s in", org, eye, prefix)
	switch {
	case s.GetRouted():
		text += " a routed range"
	case s.VlanId != nil:
		text += fmt.Sprintf(" VLAN %d", s.GetVlanId())
	default:
		text += " some VLAN"
	}
	l.list = append(l.list, text+", for "+strings.Join(s.GetInfrastructureDeviceIds(), " "))
	return l.err
}

// take returns what was sent since the last call.
func (l *earshot) take(i *Ingest) []string {
	i.telling.Wait()
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.list
	l.list = nil
	return list
}

// TestIntegrationOtherEyesHearOfSweeps has east sweep, and west poll most of the devices.
func TestIntegrationOtherEyesHearOfSweeps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'branch', 'Branch', 'lan')`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES
		('acme', 'sw-access', 'a', '192.0.2.5', 'hq', 'lan', 'west'),
		('acme', 'sw-trunk', 'b', '192.0.2.6', 'hq', 'lan', 'west'),
		('acme', 'sw-other-vlan', 'c', '192.0.2.7', 'hq', 'lan', 'west'),
		('acme', 'sw-own', 'd', '192.0.2.8', 'hq', 'lan', 'east'),
		('acme', 'sw-nobody', 'e', '192.0.2.9', 'hq', 'lan', NULL),
		('acme', 'sw-branch', 'f', '203.0.113.5', 'branch', 'lan', 'west'),
		('acme', 'router', 'g', '192.0.2.1', 'hq', 'lan', 'west')`)
	w.exec(t, `INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical, pvid, tagged_vlans) VALUES
		('acme', 'sw-access', 'ge1', 1, 6, true, 30, '{}'), ('acme', 'sw-trunk', 'ge1', 1, 6, true, 1, '{20,30}'),
		('acme', 'sw-other-vlan', 'ge1', 1, 6, true, 20, '{}'), ('acme', 'sw-own', 'ge1', 1, 6, true, 30, '{}'),
		('acme', 'sw-nobody', 'ge1', 1, 6, true, 30, '{}'), ('acme', 'sw-branch', 'ge1', 1, 6, true, 30, '{}')`)
	w.exec(t, `INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES
		('acme', 'router', 'lan', '192.0.2.1', 1, 24), ('acme', 'router', 'lan', '198.51.100.1', 2, 24)`)
	// It has been read, and is believed.
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'router-dev', 1, 'infrastructure', 'active', $1, false, $1, $1, $1)`, w.at(0))
	w.exec(t, `UPDATE infrastructure_devices SET device_id = 'router-dev' WHERE infrastructure_device_id = 'router'`)
	w.exec(t, `INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) VALUES ('acme', 'lan', '198.51.100.1', 'router-dev')`)

	now := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return now }})
	heard := &earshot{}
	i.tell = heard.tell
	// after delivers a run that was over a moment ago, at a minute of the story.
	after := func(minute float64, make func(at time.Time) *envelopev1.Envelope, change func(*envelopev1.SnapshotHeader)) []string {
		t.Helper()
		env := make(w.at(minute - 1))
		if change != nil {
			change(env.GetSnapshot().GetHeader())
		}
		now = w.at(minute).Add(5 * time.Second)
		w.deliver(t, i, env)
		return heard.take(i)
	}
	office := func(at time.Time) *envelopev1.Envelope { return w.sweep(at, macA+" 192.0.2.10") }
	annex := func(at time.Time) *envelopev1.Envelope { return w.answers(at, "198.51.100.10") }
	in30 := func(h *envelopev1.SnapshotHeader) { h.GetTarget().GetRange().VlanId = proto.Uint32(30) }
	same := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s: the eyes hear %q, want %q", what, got, want)
		}
	}

	same("a sweep", after(10, office, in30), "acme/west: 192.0.2.0/24 in VLAN 30, for sw-access sw-trunk")
	same("another one soon after", after(12, office, in30))
	same("a routed one meanwhile", after(13, annex, nil), "acme/west: 198.51.100.0/24 in a routed range, for router")
	same("one after five minutes", after(15, office, in30), "acme/west: 192.0.2.0/24 in VLAN 30, for sw-access sw-trunk")
	same("one from an eye that doesn't know the VLAN", after(25, office, nil),
		"acme/west: 192.0.2.0/24 in some VLAN, for router sw-access sw-other-vlan sw-trunk")
	same("an incomplete one", after(35, office, func(h *envelopev1.SnapshotHeader) {
		in30(h)
		h.Complete = false
		h.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED}}
	}))
	same("a VLAN that no switch has", after(36, office, func(h *envelopev1.SnapshotHeader) { h.GetTarget().GetRange().VlanId = proto.Uint32(99) }))

	// An eye that was cut off sends its old sweeps.
	old := office(w.at(40))
	in30(old.GetSnapshot().GetHeader())
	now = w.at(60)
	w.deliver(t, i, old)
	same("an old one", heard.take(i))

	// Nothing that goes wrong with telling matters to the observations.
	heard.err = errors.New("the bus is gone")
	same("without a bus", after(70, office, in30), "acme/west: 192.0.2.0/24 in VLAN 30, for sw-access sw-trunk")
	w.want(t, "the host's last sweep", `SELECT last_confirmed_alive > '`+w.at(68).Format(time.RFC3339)+`' AS seen FROM bindings WHERE ip = '192.0.2.10'`, "true")

	// Usually, one eye does both, and knows by itself.
	w.exec(t, `UPDATE infrastructure_devices SET poller_eye_id = 'east' WHERE poller_eye_id = 'west'`)
	heard.err = nil
	same("an eye that polls everything itself", after(80, office, in30))
	same("and its routed sweep", after(81, annex, nil))
}
