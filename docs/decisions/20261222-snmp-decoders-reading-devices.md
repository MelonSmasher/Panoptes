# Reading devices over SNMP

**Context.** `internal/snmp` turns the tables of switches and routers into the `snmp_*` rows. The
eye's runtime drives it, and ingest reads what it reports. Both depend on these choices.

**Decision.**

- **The poller keeps the schedules**, unlike the other collectors, whose runtime does. How often a
  device can be read depends on how long it takes, on how soon it forgets, and on whether it
  answers, and only the poller knows that. The runtime calls `AfterSweep` when a sweep has
  finished, and `PollNow` for a command.
- **After a sweep, a switch is read again within the time that it remembers a host,** which is five
  minutes for most, and no sooner: whoever has answered since the last reading is in the next one
  too. With many ranges, sweeps finish all the time, and a reading after each of them would be
  several times the traffic. A host that a sweep finds can take that long to show up on its port.
- **A device that keeps a forwarding table per VLAN gets a snapshot per VLAN**, and none for its
  default context. VRFs work the same way, for neighbors and addresses. A VLAN that a device
  stops having gets no more snapshots, so the last one stays the newest.
- **A complete snapshot can carry errors.** `UNSUPPORTED` names a table that the device doesn't have,
  and `BAD_ANSWER` with a table's name counts values that made no sense. The first error of an
  incomplete one says why.
- **The rows are what the device says.** Entries of every status are sent. Which entries show
  where a host is, which VLAN an FDB ID stands for, and which interface an LLDP port number
  means are in `internal/snmp/rules`, for whoever reads the snapshots.
- **A VLAN's ports are listed the way the device lists them:** by bridge port in the standard tables,
  by ifIndex in Cisco's and Extreme's own. Whoever reads them needs both kinds of list.

**Rules out.** Working out uplinks or locations in the eye, SNMPv1, SNMPv3 without
authentication, and anything that writes to a device.
