package collect

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var neighborJob = Job{Method: envelopev1.Method_METHOD_NEIGHBOR_TABLE, Interface: testLink}

func TestNeighborTableUsesTheKernelsConfirmationTimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Hour)
		const reachable = 30 * time.Second // the default, because vlan5 isn't on this host
		e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/24"))
		e.neighbors = func(l hostLink) ([]neighbor, error) {
			if l.name != testLink {
				t.Errorf("asked about %s", l.name)
			}
			return []neighbor{
				{ip: ip("fe80::1"), mac: mac(1), state: unix.NUD_STALE, confirmed: 40 * time.Minute, updated: 40*time.Minute - 25*time.Second},
				{ip: ip("192.0.2.9"), mac: mac(9), state: unix.NUD_REACHABLE, confirmed: 3 * time.Second, updated: 3 * time.Second},
				// The kernel heard from this one, and never had an answer from it.
				{ip: ip("192.0.2.10"), mac: mac(10), state: unix.NUD_STALE, confirmed: 10*time.Minute + 2*reachable, updated: 10 * time.Minute},
				{ip: ip("192.0.2.11"), state: unix.NUD_INCOMPLETE, confirmed: time.Minute},
				{ip: ip("192.0.2.12"), state: unix.NUD_FAILED, confirmed: time.Minute},
				{ip: ip("192.0.2.13"), mac: mac(13), state: unix.NUD_FAILED, confirmed: 20 * time.Minute, updated: time.Second},
				{ip: ip("192.0.2.14"), mac: mac(14), state: unix.NUD_PERMANENT, confirmed: time.Second},
				{ip: ip("192.0.2.15"), mac: mac(15), state: unix.NUD_NOARP, confirmed: time.Second},
				{ip: ip("192.0.2.16"), mac: mac(16), state: unix.NUD_DELAY, confirmed: time.Minute, updated: time.Second},
				{ip: ip("192.0.2.17"), mac: mac(17), state: unix.NUD_PROBE, confirmed: time.Minute, updated: time.Second},
				{ip: ip("224.0.0.251"), mac: macAddr{1, 0, 0x5e, 0, 0, 0xfb}, state: unix.NUD_NOARP},
				{ip: ip("ff02::1"), mac: allNodesMAC, state: unix.NUD_NOARP},
			}, nil
		}
		s := mustRun(t, e, neighborJob)
		mustComplete(t, s)
		type want struct {
			ip    string
			mac   bool
			state envelopev1.NeighborState
			ago   time.Duration // -1 if it was never confirmed
		}
		wants := []want{
			{"192.0.2.9", true, envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE, 3 * time.Second},
			{"192.0.2.10", true, envelopev1.NeighborState_NEIGHBOR_STATE_STALE, -1},
			{"192.0.2.11", false, envelopev1.NeighborState_NEIGHBOR_STATE_INCOMPLETE, -1},
			{"192.0.2.12", false, envelopev1.NeighborState_NEIGHBOR_STATE_FAILED, -1},
			{"192.0.2.13", true, envelopev1.NeighborState_NEIGHBOR_STATE_FAILED, -1},
			{"192.0.2.14", true, envelopev1.NeighborState_NEIGHBOR_STATE_PERMANENT, -1},
			{"192.0.2.15", true, envelopev1.NeighborState_NEIGHBOR_STATE_NOARP, -1},
			{"192.0.2.16", true, envelopev1.NeighborState_NEIGHBOR_STATE_DELAY, -1},
			{"192.0.2.17", true, envelopev1.NeighborState_NEIGHBOR_STATE_PROBE, -1},
			{"fe80::1", true, envelopev1.NeighborState_NEIGHBOR_STATE_STALE, 40 * time.Minute},
		}
		rows := s.GetNeighborTable().Rows
		if len(rows) != len(wants) {
			t.Fatalf("%d rows, want %d: %v", len(rows), len(wants), rows)
		}
		for i, w := range wants {
			r := rows[i]
			a, _ := netip.AddrFromSlice(r.Ip)
			ago := time.Duration(-1)
			if r.ConfirmedAt != nil {
				ago = time.Since(r.ConfirmedAt.AsTime())
			}
			if a != ip(w.ip) || (r.Mac != nil) != w.mac || r.State != w.state || ago != w.ago {
				t.Errorf("row %d: %v, confirmed %v ago; want %+v", i, r, ago, w)
			}
		}
		// The IPv6 host is one to ask from now on. IPv4 hosts are found by sweeps.
		if got := e.known.pairs(testLink, everyIPv6); !slices.Equal(got, []arpPair{{ip("fe80::1"), mac(1)}}) {
			t.Errorf("known IPv6 hosts: %v", got)
		}
		if got := e.known.pairs(testLink, cidr("0.0.0.0/0")); len(got) != 0 {
			t.Errorf("known IPv4 hosts: %v", got)
		}
	})
}

func TestNeighborTableThatCannotBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newTestEngine(t, &wire{}, attachedConfig("192.0.2.0/24"))
		e.neighbors = func(hostLink) ([]neighbor, error) { return nil, errors.New("no") }
		wantIncomplete(t, mustRun(t, e, neighborJob), envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL)
		e.host = func() (hostState, error) { return hostState{}, nil }
		s := mustRun(t, e, neighborJob)
		wantIncomplete(t, s, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERFACE)
		if s.GetNeighborTable() == nil {
			t.Error("the snapshot has no rows message")
		}
	})
}
