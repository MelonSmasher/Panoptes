package identity

import (
	"net/netip"
	"time"
)

// Changes is everything one batch changed, to be applied in one transaction. Each row
// appears once, in its final form. Write devices before the bindings that refer to them.
type Changes struct {
	Devices []DeviceChange
	// Archived is the same as Bindings, for those that evidence can't change any more.
	Archived []Binding
	// Addresses and Bindings are upserts, by key and by ID.
	Addresses []Address
	Bindings  []Binding
	// AddAnswers and RemoveAnswers change what's kept on the address records. An answer is
	// removed once it has joined a binding.
	AddAnswers    []Answer
	RemoveAnswers []Answer
	Aliases       []Alias
	// Partings are what users took apart. They come after everything else.
	Partings []Parting
	// Parted lists pairs of devices that shared a MAC without a device_macs move
	// (such as an unlisted MAC on a polled device's binding that moved out to a host).
	Parted [][2]DeviceID
	// Sightings and Sweeps are to be added to what's kept. Both can be deleted once they're
	// older than Config.Horizon, even for an address that's still contested. The newest sweep
	// of each range stays.
	Sightings []Sighting
	Sweeps    []Sweep

	// Days are to be added to what's kept, unless they're there. Together with the day of each
	// device's LastSeen, which is always there, they're all days on which it was seen, also by
	// evidence that arrived late. What a device was seen on before it was merged stays under its old
	// ID. They can be deleted once nobody wants to know any more.
	Days []DeviceDay

	// PollTimes are to be added to what's kept. They can be deleted once they're older than
	// Config.Horizon, except for the newest of each table.
	PollTimes []PollTime
	// Listings is an upsert by ID. A listing can be deleted once it ended before
	// Config.Horizon.
	Listings       []Listing
	RemoveListings []ListingID
	// Unsettled marks addresses that keep changing hands, and Settled the ones that don't any
	// more. An address is unsettled for as long as it's kept.
	Unsettled []Unsettled
	Settled   []AddrKey

	// Events are in the order they happened.
	Events []Event
	Enrich []EnrichRequest

	// Charges says who the changes are put down to, and Disputes which reporters contradict each other.
	Charges  []Charge
	Disputes []Dispute
	// NotItsOwn lists the hosts whose MACs a polled device says are its own, though it doesn't look
	// that way.
	NotItsOwn []Claimed
	// Skewed lists the reporters whose clocks run ahead by more than the tolerance.
	Skewed []Skew
	// Dropped lists the rows that were ignored.
	Dropped []Drop
	// DroppedNames and DroppedLookups do the same for Batch.Names and Batch.Lookups.
	DroppedNames   []Drop
	DroppedLookups []Drop
	DroppedPolls   []Drop
}

// Empty reports whether there's nothing to write or announce, and so nothing to pay for either, apart
// from Days: the engine doesn't know which of those are there already.
func (c *Changes) Empty() bool {
	return len(c.Devices) == 0 && len(c.Addresses) == 0 && len(c.Bindings) == 0 && len(c.Archived) == 0 &&
		len(c.AddAnswers) == 0 && len(c.RemoveAnswers) == 0 && len(c.Aliases) == 0 && len(c.Partings) == 0 &&
		len(c.Parted) == 0 && len(c.Sightings) == 0 && len(c.Sweeps) == 0 && len(c.PollTimes) == 0 &&
		len(c.Listings) == 0 && len(c.RemoveListings) == 0 && len(c.Unsettled) == 0 && len(c.Settled) == 0 &&
		len(c.Events) == 0 && len(c.Enrich) == 0 && len(c.Charges) == 0
}

// DeviceChange is a device to insert or update.
type DeviceChange struct {
	Device Device
	// BaseVersion is the version the change was computed from, or zero for an insert. The
	// write must fail if the stored version differs. Then reload and apply the batch again.
	BaseVersion int64
	// Reindex says that something the search index shows has changed, so the device needs an
	// index trigger. Without it, only times moved.
	Reindex bool
}

// DeviceDay says that a device was seen on a day.
type DeviceDay struct {
	Device DeviceID
	// Day is its start, in UTC.
	Day time.Time
}

func dayOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// Alias redirects a merged device's ID. Aliases are always one step long: writing one also
// repoints every alias that leads to Old, so that it leads to New.
type Alias struct {
	Old, New DeviceID
	At       time.Time
	// Addr is the address that Old was known by, if nobody knew more of it.
	Addr AddrKey
}

// Parting is that a part of a device is one of its own now. Changes only has the bindings that were loaded.
// From's others go to To as well if To owns their MAC, or if they have none and are for one of Addrs. So do
// those of the devices that are a part of From: a merge only moves the last one that has ended, and leaves the
// older ones with the ID that they had. If any of them stayed behind, they'd still be on From's page, and evidence
// that arrives late at the same address would be joined to the wrong device. What's known of the services at an
// address goes with its open binding.
type Parting struct {
	From, To DeviceID
	Addrs    []AddrKey
	// Since is when To was first seen, if a merge is undone. Whoever had one of Addrs before that is still a
	// part of From: those are the bindings that began before it and had ended by then. One that has only begun
	// before it is To's, with evidence that arrived late.
	Since time.Time
	// Undone says that To had been merged into From. Its alias ends, and the ones that led to To before the
	// merge lead there again: Device.MergedInto still says which those are. That comes first, so nothing of theirs
	// has to move.
	Undone bool
	// Recorded says that the merge has kept a record. Then all bindings that have to move are in Changes. Merged is when
	// that was.
	Recorded bool
	Merged   time.Time
	// Took are the days on which To was seen, Kept those on which From was, and Left those on which From wasn't, as far
	// as anybody can tell. Since the merge, the two were written down as one. The first two only count if either is known
	// to have been seen on that day.
	Took, Kept, Left []time.Time
	// Shared are the addresses that both used while they were one, and when. Nobody can say which of the two it was at
	// what time.
	Shared []SharedTime
}

// SharedTime is an address at a time when either of two devices could have had it.
type SharedTime struct {
	Addr     AddrKey
	From, To time.Time
}

// Moves reports whether a binding without a MAC goes from one device to the other.
func (p Parting) Moves(b *Binding) bool {
	return SplitOff{Addrs: p.Addrs}.has(b, p.Since)
}

// EventType names an event, as in the evt.* subjects.
type EventType string

const (
	EventNew EventType = "device.new"
	// EventReturned says that a stale or retired device was seen again.
	EventReturned EventType = "device.returned"
	// EventStale says that nothing shows a device to be there any more.
	EventStale EventType = "device.stale"
	// EventIPChanged says that an IPv4 binding changed. IPv6 addresses change quietly.
	EventIPChanged EventType = "device.ip_changed"
	// EventConflict says that a MAC is in several address spaces at the same time.
	EventConflict EventType = "device.conflict"
	// EventIPConflict says that several hosts seem to use one IPv4 address: it's contested, or
	// unsettled. It's about the device that holds the address meanwhile.
	EventIPConflict      EventType = "device.ip_conflict"
	EventHostnameChanged EventType = "device.hostname_changed"
	// EventUpdated says a device's record changed other than through what it does: it was
	// promoted, or a user edited it.
	EventUpdated EventType = "device.updated"
	// EventMerged is about the device that remains.
	EventMerged  EventType = "device.merged"
	EventRetired EventType = "device.retired"
)

// UpdateReason says why a device.updated event was sent.
type UpdateReason string

const (
	UpdatePromoted UpdateReason = "promoted"
	UpdateUserEdit UpdateReason = "user_edit"
	// UpdateSplit means a MAC was split off. Both devices get an event.
	UpdateSplit UpdateReason = "split"
)

// Host is one MAC seen using a contested address, and its device. That's empty for a virtual gateway.
type Host struct {
	Device DeviceID
	MAC    MAC
}

// Claimed is a MAC that a polled device lists and that another device has. Surely says that it's that one's, and
// not just that nobody can tell.
type Claimed struct {
	Host
	Surely bool
}

// Event is a change to announce.
type Event struct {
	Type   EventType
	Device DeviceID
	// At is the observation time of the evidence that caused it.
	At time.Time
	// Baseline marks events about devices found in new coverage's first cycle.
	Baseline bool
	// Unannounced marks those that nobody is told about, because they only come from an update (see Staleness).
	Unannounced bool
	// SignedIn marks those that only a sign-in to the network says, or that no other followed: see MethodSignIn. Nobody is told
	// about them either.
	SignedIn bool
	// Randomized is set for devices with a randomized MAC, which have their own alert policy.
	Randomized bool
	// Visitor says that the device was a visitor then (see Device.VisitorSince).
	Visitor bool
	// VisitorSince is set for a device.new about one that had been a visitor since then, and has now been seen in
	// another network for the first time.
	VisitorSince time.Time
	// Space and IP are the address the event is about, if any.
	Space SpaceID
	IP    netip.Addr

	// Reason is set for device.updated.
	Reason UpdateReason
	// Merged is the device that's gone, for device.merged.
	Merged DeviceID
	// LastSeen is when a stale device was last seen, or a returned one before it returned.
	LastSeen time.Time
	// Unwatched is set for a stale device that nobody looks for any more. It lists the eyes and
	// switches that had seen it last.
	Unwatched []string
	// OldIP is the address the device had before, for device.ip_changed. IP is the new one.
	OldIP netip.Addr
	// MAC and Spaces say what's in conflict.
	MAC    MAC
	Spaces []SpaceID
	// Hosts lists everyone seen using the address, the holder included, for
	// device.ip_conflict: one entry for each MAC.
	Hosts []Host
	// Router is the polled device whose own address it is, for device.ip_conflict, if it's one's.
	Router DeviceID
	// Disputed says for device.ip_conflict that no reporter has seen more than one of the hosts, so
	// that it's in Changes.Disputes too.
	Disputed bool
	// OldName and NewName are set for device.hostname_changed. NewName is empty if the device
	// has no name any more.
	OldName, NewName string
}

// EnrichReason says why a device needs an enrichment job.
type EnrichReason string

const (
	EnrichNewDevice   EnrichReason = "new_device"
	EnrichIPv4Changed EnrichReason = "ipv4_changed"
	EnrichMACChanged  EnrichReason = "mac_changed"
)

// EnrichRequest asks for one job for a device, covering every address it holds in one
// address space, so that jobs for its IPv4 and IPv6 addresses don't evict each other.
type EnrichRequest struct {
	Device  DeviceID
	Space   SpaceID
	Reason  EnrichReason
	Targets []Target
}

// Target is an address to enrich, and the generation its results are valid for.
type Target struct {
	IP         netip.Addr
	Generation int64
}

// Skew is a reporter whose clock runs ahead.
type Skew struct {
	Reporter string
	// Ahead is the largest difference seen in the batch.
	Ahead time.Duration
}

// Drop is a row that was ignored.
type Drop struct {
	// Index is the row's position in the batch's list.
	Index  int
	Reason DropReason
}
