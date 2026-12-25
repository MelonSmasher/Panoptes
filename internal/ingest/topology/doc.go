// Package topology works out how switches are wired together, and where hosts are plugged in,
// from what the switches say over SNMP.
//
// It's a pure library: no database, no network and no clock. The same snapshots give the same
// result, in whatever order they arrive. Nothing in it remembers anything.
//
// It goes in steps, and each has its own function:
//
//  1. ReadPorts names a device's ports, says which are part of a LAG, and which VLANs they
//     carry. A port goes by its name, because its number can change when the device restarts.
//  2. ReadNeighbors lists what a device hears over LLDP and CDP, port by port. ReadEDP does it for EDP.
//  3. Resolve finds out which neighbors are devices that are polled too.
//  4. Wire says which ports are uplinks, and why, and which are one and the same place. The
//     rest are edge ports.
//  5. ReadForwarding places the entries of a forwarding table on ports.
//  6. History.Add keeps track of when each entry was there, from poll to poll.
//  7. Locate says where a MAC address is plugged in.
//
// The rules are NetDisco's (https://github.com/netdisco/netdisco), with these differences:
//   - An uplink stays one for a while after its neighbor has gone quiet. Otherwise, for the
//     minutes between a link coming back and the next look at the neighbors, everyone behind
//     it would seem to have moved there.
//   - If several edge ports have a MAC address at the same time, it's at the one with the
//     fewest hosts: the others are on the way there, through a switch that nobody polls.
//   - An address doesn't move because it was quiet for a poll or two.
//
// NetDisco is under the BSD-3-Clause license. No code was copied from it.
package topology
