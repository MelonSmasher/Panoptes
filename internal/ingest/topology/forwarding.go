package topology

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

// Entry is a MAC address that a switch forwards to one of its ports.
type Entry struct {
	MAC identity.MAC
	// VLAN is 0 if the switch doesn't say, or if it could be one of several.
	VLAN uint32
	// Port is by name, and can be a member of a LAG.
	Port string
}

func (e Entry) compare(o Entry) int {
	return cmp.Or(e.MAC.Compare(o.MAC), cmp.Compare(e.VLAN, o.VLAN), cmp.Compare(e.Port, o.Port))
}

// Forwarding is what a forwarding table says about hosts.
type Forwarding struct {
	// Entries are in order, without repeats.
	Entries []Entry
	// Static are the ones among them that somebody typed in. They say where a host is meant to
	// be, and not that it's there.
	Static map[Entry]bool
	// Skipped is how many entries can't be placed on a port.
	Skipped int
}

// ErrRenumbered means that a forwarding table can't be read with a device's interfaces from
// before it: the numbers mean something else since. The next look at the interfaces helps.
var ErrRenumbered = errors.New("topology: the device has numbered its interfaces anew")

// ReadForwarding places the entries of a forwarding table on ports. The device's interfaces
// were read at one time, and the table at another. Its own addresses, and entries that don't
// say where a host is, are left out.
//
// ofVLAN is for a device that has a table for each VLAN. Cisco's switches number the bridge ports
// of each one anew, so the numbers in it only mean something with the map that comes with it. In a
// table for the whole device, a number that means something else than it does with the interfaces
// is a sign that the device has restarted in between.
func ReadForwarding(rows *envelopev1.SnmpFdbRows, readAt time.Time, ports *Ports, portsReadAt time.Time, ofVLAN bool) (Forwarding, error) {
	out := Forwarding{Static: map[Entry]bool{}}
	bridge := map[uint32]uint32{}
	for _, b := range rows.GetBridgePorts() {
		bridge[b.BridgePort] = b.IfIndex
		if known, ok := ports.bridge[b.BridgePort]; ok && known != b.IfIndex && !ofVLAN {
			return out, ErrRenumbered
		}
	}
	if len(bridge) == 0 && !ofVLAN {
		bridge = ports.bridge
	}
	own := ports.own()
	vlan := rules.ForwardingVLANs(rows)
	mapped := map[uint32]bool{}
	mappedVLANs := map[uint32]bool{}
	for _, v := range rows.GetVlans() {
		mapped[v.FdbId] = true
		mappedVLANs[v.VlanId] = true
	}
	knownVLANs := map[uint32]bool{}
	if ports.VLANsComplete {
		for _, v := range ports.VLANs {
			knownVLANs[v.ID] = true
		}
	}
	learned := map[Entry]bool{}
	seen := map[Entry]bool{}
	for _, r := range rows.GetEntries() {
		mac := macOf(r.Mac)
		// Its own are in its table as its own. One that it has learned on a port is there as well, whatever
		// it says.
		if !rules.ShowsLocation(r) || !usable(mac) || own[mac] && r.GetStatus() != envelopev1.FdbStatus_FDB_STATUS_LEARNED {
			continue
		}
		ifIndex, ok := bridge[r.GetBridgePort()]
		if !ok {
			out.Skipped++
			continue
		}
		p := ports.ByIndex(ifIndex)
		if p == nil {
			if portsReadAt.Before(readAt) {
				return out, ErrRenumbered
			}
			out.Skipped++
			continue
		}
		v := vlan(r)
		// Drop an unmapped FDB-ID-as-VLAN guess when the FDB map already assigns that VLAN to
		// another FDB ID, or when the switch's complete VLAN list is present and doesn't contain it.
		if v != 0 && r.VlanId == nil && r.FdbId != nil && !mapped[*r.FdbId] {
			if mappedVLANs[v] || (len(knownVLANs) > 0 && !knownVLANs[v]) {
				v = 0
			}
		}
		e := Entry{MAC: mac, VLAN: v, Port: p.Name}
		if e.VLAN > maxVLAN {
			e.VLAN = 0
		}
		seen[e] = true
		if r.GetStatus() != envelopev1.FdbStatus_FDB_STATUS_MGMT {
			learned[e] = true
		}
	}
	out.Entries = slices.SortedFunc(maps.Keys(seen), Entry.compare)
	for e := range seen {
		if !learned[e] {
			out.Static[e] = true
		}
	}
	return out, nil
}

// Span is a stretch of polls that all had an entry, from the first to the last of them.
type Span struct{ First, Last time.Time }

// History is when each entry of one forwarding table was there, from poll to poll. A device
// with a table for each VLAN has a history for each.
//
// It doesn't depend on the order in which the polls are added.
type History struct {
	// Polls are the complete ones, in order.
	Polls []time.Time
	// Spans are in order. Between two spans of an entry, there's a poll that didn't have it.
	Spans map[Entry][]Span
}

// Add adds a poll. It returns the entries whose spans have changed, other than by still being
// there. A poll that's there already changes nothing.
func (h *History) Add(at time.Time, entries []Entry) []Entry {
	i, known := slices.BinarySearchFunc(h.Polls, at, time.Time.Compare)
	if known {
		return nil
	}
	var before, after time.Time // the polls around it, or zero
	if i > 0 {
		before = h.Polls[i-1]
	}
	if i < len(h.Polls) {
		after = h.Polls[i]
	}
	h.Polls = slices.Insert(h.Polls, i, at)
	if h.Spans == nil {
		h.Spans = map[Entry][]Span{}
	}

	has := make(map[Entry]bool, len(entries))
	var changed []Entry
	for _, e := range entries {
		if has[e] {
			continue
		}
		has[e] = true
		if h.present(e, at, before, after) {
			changed = append(changed, e)
		}
	}
	for e := range h.Spans {
		if !has[e] && h.absent(e, at, before, after) {
			changed = append(changed, e)
		}
	}
	slices.SortFunc(changed, Entry.compare)
	return changed
}

// present notes that a poll between two others had the entry. It reports whether that was
// anything but more of the same.
func (h *History) present(e Entry, at, before, after time.Time) bool {
	spans := h.Spans[e]
	touches := func(s Span) bool {
		return !s.First.After(at) && !s.Last.Before(at) ||
			!before.IsZero() && s.Last.Equal(before) || !after.IsZero() && s.First.Equal(after)
	}
	merged, joined := Span{at, at}, 0
	var was Span
	var out []Span
	for _, s := range spans {
		if !touches(s) {
			out = append(out, s)
			continue
		}
		joined++
		was = s
		if s.First.Before(merged.First) {
			merged.First = s.First
		}
		if s.Last.After(merged.Last) {
			merged.Last = s.Last
		}
	}
	out = append(out, merged)
	slices.SortFunc(out, func(a, b Span) int { return a.First.Compare(b.First) })
	h.Spans[e] = out
	// It's more of the same if it only goes on, or was known to have been there all along.
	return joined != 1 || !was.First.Equal(merged.First) || !was.Last.Equal(merged.Last) && !after.IsZero()
}

// absent notes that a poll between two others didn't have the entry. Only one in the middle of
// a span, or the newest one, says anything new.
func (h *History) absent(e Entry, at, before, after time.Time) bool {
	for i, s := range h.Spans[e] {
		if s.First.Before(at) && s.Last.After(at) {
			h.Spans[e] = slices.Replace(slices.Clone(h.Spans[e]), i, i+1, Span{s.First, before}, Span{after, s.Last})
			return true
		}
		if after.IsZero() && s.Last.Equal(before) {
			return true // it was there until now
		}
	}
	return false
}

// Run is a span of one entry, on one device.
type Run struct {
	Entry
	Device string
	Span
	// Current says that the newest poll of its table has it. Polled is when that was.
	Current bool
	Polled  time.Time
}

// newer orders sightings of one address on one device: by how lately it was there, and then by
// when it got there. The rest only makes sure that there's one answer.
func (r Run) newer(o Run) bool {
	return cmp.Or(r.Last.Compare(o.Last), r.First.Compare(o.First), cmp.Compare(o.Port, r.Port), cmp.Compare(r.VLAN, o.VLAN), r.MAC.Compare(o.MAC)) > 0
}

// Runs lists the history as runs, in the order of the entries.
func (h *History) Runs(device string) []Run {
	if len(h.Polls) == 0 {
		return nil
	}
	newest := h.Polls[len(h.Polls)-1]
	var out []Run
	for _, e := range slices.SortedFunc(maps.Keys(h.Spans), Entry.compare) {
		for _, s := range h.Spans[e] {
			out = append(out, Run{Entry: e, Device: device, Span: s, Current: s.Last.Equal(newest), Polled: newest})
		}
	}
	return out
}
