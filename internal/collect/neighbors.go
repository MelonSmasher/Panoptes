package collect

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/eye/dump"
)

// A neighbor is an entry of the kernel's neighbor table.
type neighbor struct {
	ip    netip.Addr
	mac   macAddr // zero if it isn't resolved
	state int     // NUD_*
	// How long ago the kernel last had proof that the neighbor was reachable, and how long
	// ago the entry last changed.
	confirmed, updated time.Duration
}

// neighborTable reads the kernel's neighbor entries for one interface.
func (e *Engine) neighborTable(_ context.Context, r *run) error {
	link, err := e.attached(r.host, r.iface.Name)
	if err != nil {
		return err
	}
	now := e.clk.Now()
	entries, err := e.neighbors(link)
	if err != nil {
		return err
	}
	rows := r.snapshot.GetNeighborTable()
	for _, n := range entries {
		if n.ip.IsMulticast() || n.ip.IsUnspecified() || n.ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			continue // the kernel makes entries for groups too
		}
		row := &envelopev1.NeighborTableRow{Ip: n.ip.AsSlice(), State: neighborState(n.state)}
		if n.mac != (macAddr{}) {
			row.Mac = bytes.Clone(n.mac[:])
		}
		if at, ok := n.confirmedAt(now, link.reachable(n.ip)); ok {
			row.ConfirmedAt = timestamppb.New(at)
			if n.ip.Is6() {
				e.known.heard(link.name, arpPair{n.ip, n.mac})
			}
			e.names.found(link.name, n.ip, n.mac, at)
		}
		rows.Rows = append(rows.Rows, row)
	}
	slices.SortFunc(rows.Rows, func(a, b *envelopev1.NeighborTableRow) int {
		return cmp.Or(cmp.Compare(len(a.Ip), len(b.Ip)), bytes.Compare(a.Ip, b.Ip))
	})
	return e.stillAttached(link)
}

// confirmedAt returns when the kernel last had proof that the neighbor was reachable, if it's
// sure that it had any. reachable is the interface's base_reachable_time.
//
// The kernel doesn't say when it never had any. If it has only heard from a neighbor, or
// heard that it has a new MAC, it sets the confirmation to twice the reachable time in the
// past, so that the entry is stale from the start. A stale entry with exactly that distance
// between its confirmation and its last change is such a one.
//
// While the kernel is checking an entry (DELAY and PROBE), and after that has failed, the
// last change was the check, so there's no telling any more. A wrong time could make it look
// as if two hosts were sharing the address. No time only means that this row isn't evidence,
// and the kernel is done checking within seconds.
func (n neighbor) confirmedAt(now time.Time, reachable time.Duration) (time.Time, bool) {
	const tick = 10 * time.Millisecond // the times are in hundredths of a second
	switch {
	case !n.mac.host():
		return time.Time{}, false
	case n.state == unix.NUD_REACHABLE:
	case n.state == unix.NUD_STALE && (n.confirmed-n.updated-2*reachable).Abs() > 2*tick:
	default:
		return time.Time{}, false
	}
	return now.Add(-n.confirmed), true
}

func neighborState(nud int) envelopev1.NeighborState {
	switch nud {
	case unix.NUD_INCOMPLETE:
		return envelopev1.NeighborState_NEIGHBOR_STATE_INCOMPLETE
	case unix.NUD_REACHABLE:
		return envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE
	case unix.NUD_STALE:
		return envelopev1.NeighborState_NEIGHBOR_STATE_STALE
	case unix.NUD_DELAY:
		return envelopev1.NeighborState_NEIGHBOR_STATE_DELAY
	case unix.NUD_PROBE:
		return envelopev1.NeighborState_NEIGHBOR_STATE_PROBE
	case unix.NUD_NOARP:
		return envelopev1.NeighborState_NEIGHBOR_STATE_NOARP
	case unix.NUD_PERMANENT:
		return envelopev1.NeighborState_NEIGHBOR_STATE_PERMANENT
	}
	// Among them NUD_NONE, which an entry has before the kernel has tried anything.
	return envelopev1.NeighborState_NEIGHBOR_STATE_FAILED
}

func readNeighbors(l hostLink) ([]neighbor, error) {
	list, err := dump.Whole(func() ([]netlink.Neigh, error) { return netlink.NeighList(l.index, netlink.FAMILY_ALL) })
	if err != nil {
		return nil, fmt.Errorf("listing the neighbors on %s: %w", l.name, err)
	}
	var out []neighbor
	for _, n := range list {
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok || n.Flags&unix.NTF_PROXY != 0 {
			continue
		}
		entry := neighbor{
			ip: ip.Unmap(), state: n.State,
			confirmed: time.Duration(n.Confirmed) * 10 * time.Millisecond,
			updated:   time.Duration(n.Updated) * 10 * time.Millisecond,
		}
		if len(n.HardwareAddr) == 6 {
			entry.mac = macAddr(n.HardwareAddr)
		}
		out = append(out, entry)
	}
	return out, nil
}

// reachable returns the kernel's base_reachable_time for an address on the interface.
func (l hostLink) reachable(ip netip.Addr) time.Duration {
	family := "ipv4"
	if ip.Is6() {
		family = "ipv6"
	}
	b, err := os.ReadFile("/proc/sys/net/" + family + "/neigh/" + l.name + "/base_reachable_time_ms") //nolint:gosec // the kernel vouches for the name
	if ms, convErr := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && convErr == nil {
		return time.Duration(ms) * time.Millisecond
	}
	return 30 * time.Second // the default
}
