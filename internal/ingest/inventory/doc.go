// Package inventory keeps the devices in Postgres: who they are, which addresses they have
// and had, and what they announce about themselves.
//
// Only ingest decides these things, by the rules in package identity, and users do, who merge and split
// devices in the API. It goes through this package too. Others read the tables, and change nothing but what
// users say about a device.
//
// # Reading a device
//
//   - devices has one row per device, also for those that were merged or retired. Search
//     and the lists show the active and the stale ones. A device whose kind is provisional
//     shows as provisional while it's active.
//   - device_macs, device_names, device_tags and passive_services have its current state.
//     dhcp_clients goes by MAC address: take the row of the address space that the MAC was
//     seen in.
//   - bindings has the addresses. A row with no closed_at is open. For a stale device, the
//     last known address in each address space is the closed one with the newest last_held,
//     leaving out those with the close_reason "contested", which it never really held.
//   - device_aliases leads from the ID of a merged device to the one it's part of now, always
//     in one step.
//   - The timeline is in events, plus binding_history, device_name_history and
//     passive_service_history. bindings has the closed ones that haven't moved to history yet.
//
// Who saw a device is in two places. bindings.sources lists the methods and the eyes that
// reported an address. device_macs.presence has the same under "sources" for each address
// space, for a MAC that was only overheard without an address. In both, a method that ends in
// "_name" only passed on a name.
//
// # Who has an address now
//
// The open binding of (org_id, address_space_id, ip), of which there's at most one, has the
// device, the generation, and whether the address is contested. If there's none, the last
// known holder is the closed binding with the newest closed_at, again without the contested
// ones, and without those that were "merged", which only answered for a device that was found
// later. A binding without a device is a virtual gateway's address.
//
// # Where a device is plugged in
//
// locations goes by MAC address, so join it with device_macs: the owner of a location's MAC is
// the row with the address space of the switch, or else the one without any. A device can have
// several locations, one for each VLAN of each of its MACs. A location stays when the device
// goes quiet, and only its last_seen says for how long. What's plugged into a port is every
// location with that infrastructure_device_id and port. location_history has the earlier ones.
//
// A polled switch, router or access point is a row of infrastructure_devices. Its device_id is
// the switch as a device, which the search index and everyone else call it by. The tables named
// infrastructure_* have what it says about itself:
//
//   - infrastructure_interfaces has all of its interfaces. The ports that a person would call
//     ports are the physical ones, in the order of if_index. Hosts are only looked for on those
//     whose role is edge.
//   - infrastructure_neighbors has who announces themselves on each port: other switches, but
//     also phones and access points. A link between two polled devices is a row with a
//     remote_device_id, and usually there's one from each side.
//   - infrastructure_state has its system name and so on, and how fresh all of it is.
//
// One with out_of_service_at isn't in use any more. Nobody reads it, and it isn't wired to anything. What's in these
// tables stays as it was, for when it's brought back, and so does its device, which is still of the kind
// "infrastructure" and never hidden. Its name and its address can be another's.
//
// # Changing a device
//
// Something that a user changed and the search index shows (a tag, a name, the note, whether
// it's known) goes in one transaction with version = version + 1 on the device, and an index
// trigger from package outbox. Update the devices row first: its lock keeps ingest from
// working on the same device meanwhile.
package inventory
