# Ports with other numbers, other names, and tables that can't be read

**Context.** A review of how switches are read found cases where a real one would behave differently
from the simulated ones, and hosts would be nowhere, or seem to move.

**Decision.**

- **A table for one VLAN has bridge ports of its own.** Cisco's switches number them anew in each
  VLAN's context. What a number means there comes from the map that's read with the table, and never
  from the one for the interfaces. Without a map, the table's entries count as `unknown_port`. For a
  table of the whole device, a map that disagrees with the interfaces still means that the device
  has restarted, and the table waits for the next look at them.
- **A VLAN that can't be read isn't empty.** Its hosts stay where they were until the switch doesn't
  have the VLAN any more, or no port carries it. Until now, that was over after an hour.
- **A port with another name is the same port** if it has the same number and type, its old name is
  gone, and no port had the new one. Its hosts, its neighbors and what an administrator says about
  it are taken along, and nobody has moved. Two ports that swap their names look like two cables
  that were swapped.
- **What a switch couldn't be asked for is what it was.** The eye reports a list of interfaces even
  if a descriptive column can't be read. The gaps are filled from the list before: aliases, speeds,
  states, VLANs, the ports that carry them, and MLAGs. If the numbers of the ports show that the
  switch has restarted in between, what was said by number isn't used.

**What's left.**

- Earlier places in `location_history` keep the port's old name. So a host that comes back to a
  port that was renamed in the meantime is new on it once more.
- A host that's only known from the table of a VLAN that can't be read goes stale like one that's
  silent, because a switch counts as watched as long as any of its tables is read. Its location stays.
