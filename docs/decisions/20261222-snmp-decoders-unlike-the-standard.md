# Switches that aren't like the recorded ones

**Context.** A review compared how switches are read with what their vendors document. The simulated
ones had been too well behaved. None of this has been tried on real equipment.

**Decision.**

- **A list of interfaces is complete if hosts can be placed on ports with it:** the interfaces' names,
  types and addresses, the bridge ports, the LAGs, and on Cisco the list of VLANs. If aliases,
  speeds, states, the VLANs of ports or MLAGs can't be read, that's an error in a complete snapshot.
  Until now, one broken column meant that nobody was ever found on that switch.
- **Where a column ends only shows by what comes after it.** If that can't be read, the column is
  whole anyway, when it has as many rows as the others or when what's far behind it fails in the same
  way. If the device was only silent, it's asked for the rest once more when it's back. That's not for forwarding tables: one that's cut off without anybody noticing would make
  hosts disappear.
- **A context that a device turns down is asked for once an hour,** or when somebody reads the device
  by hand. In between, its snapshots say why it's missing. The others are still read, because some
  versions of IOS need a line of configuration for each VLAN, and only some may have one.
  `snmpUnavailableContexts` and an authorization error count like an unknown context.
- **Which VLANs a Cisco switch has comes from the last look at its interfaces,** for up to an hour.
  Those tables are large on a switch with many VLANs, and were read for every forwarding table.
- **Forwarding tables are only read once the interfaces have been, completely,** since the device
  last started, and since the eye did, which can't know what happened before. A restart can number
  the interfaces anew, and hosts would be found on the wrong ports. The device's uptime shows it. Its
  bridge ports often don't: they can have the same numbers as before, for other ports, and in the
  tables of Cisco's VLANs they're numbered in their own way at all times. If the interfaces can't be
  read, they're tried again after 1, 2, 4, 8 and 16 minutes, and then as often as any table that
  doesn't work.
- **A sweep doesn't have a switch read sooner whose table couldn't be read lately.** It's asked less
  often because it's struggling.
- **On EXOS, the ports of a VLAN are numbered in whichever way fits the interfaces:** a thousand for
  each slot, or just the port. A switch that isn't in a stack can call itself slot 0 or slot 1.
- **A MAC address in Extreme's own table counts on every port,** also on one that the standard list
  of bridge ports leaves out. That port gets a number of its own in the snapshot.
- **An address can come as an IpAddress, as bytes or as text,** such as that of an MLAG peer.
- **A run may unpack a million ports from all of its lists of ports together.** Such a list has a bit
  for each port, so a few megabytes of them would be hundreds in memory. With just as many as fit, a
  run was measured to take at most 53 MiB, and its snapshot 2 MiB. More count as a run that's too
  large.
- **A switch has restarted if it started after its interfaces were read,** and not if its uptime is lower
  than the last time: it can have caught up again, or have started twice. When it started is now minus
  its uptime, by the clock that can't be set, and by the one on the wall, because the first stands still
  while a host sleeps. That's looked at before and after each forwarding table, also those of single
  VLANs. Its neighbors are read again too, because they go by the same numbers. An uptime that never
  changes counts as none, and a switch that always seems to have just started is given more and more
  time in between. After 497 days, an uptime starts over, and that costs one reading of the interfaces.
- **A large run that waits for its turn isn't slow.** The wait doesn't count toward how long the run
  took, which decides when it runs again, nor toward the 15 minutes that it may take. What it had taken before does.
- **How sure a router is of a host comes along with its cache entries,** from `ipNetToPhysicalState`,
  also for the IPv4 entries of the older table if both have the same pair on the same interface. If
  the device doesn't say, or can't be asked, there's nothing instead, and the reading is complete.
  net-snmp 5.9.5.2 on Linux, asked in a container, calls permanent entries reachable, so only their
  type tells that there may be no host. An entry that it's still asking for is incomplete and has no
  MAC address, and failed ones aren't there. On a router with 10,000 entries, the column takes a
  quarter more requests.
