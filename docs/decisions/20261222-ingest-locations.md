# Switches, and where devices are plugged in

**Context.** Eyes read switches and routers over SNMP. Ingest turns that into who is wired to
whom, and into the port that each device is plugged into. The indexer, the api and the pages
about devices read the result. The package comment of `internal/ingest/inventory` says how.

**Decision.**

- **A polled switch is two rows**: one in `infrastructure_devices`, which an administrator adds,
  and one in `devices`, which it gets when it first answers. Events, the search index and links
  use the second one's ID.
- **Ports go by name.** A device can number its interfaces anew when it restarts. The name is
  `ifName`, or `ifDescr` if that's missing or not unique, or `#` and the number.
- **Forwarding tables are kept as runs**: an address was on a port from one reading to another.
  While it stays there, nothing is written. Two days of them are enough to work out every
  location again when the wiring turns out to be different.
- **Locations go by MAC address and VLAN.** Whose MAC it is can change when devices are merged or
  split, and the location doesn't.
- **Only edge ports have locations.** A port is an uplink if a polled switch announces itself on
  it, or has its own address in the table there. Everything else is an edge, also a port with a
  switch, a phone or an access point behind it that nobody polls. An administrator can say
  otherwise, per port, in `port_overrides`.
- **A location outlives the host's presence.** It says where a device was last plugged in, like the
  last known address of a stale device. It ends when the MAC turns up elsewhere.
- **A forwarding table shows that a MAC is on the network.** It keeps a device from going stale,
  and it never counts as an answer from the device.

**Rules out.** Writing every entry of every reading, and locations on uplinks.
