# The list of all VLANs

**Context.** Which VLANs are there, what are they called, and which of them does nobody use? The map says it for
one site and the search for the devices, and neither knows a VLAN that nobody is in.

**Decision.**

- **`ListVlans` goes by the number,** and has all names that the switches give it, the most common one first. Two
  sites can use one number for different networks, so it can be asked for one site.
- **A VLAN is in the list if a switch knows it, if it's on a port, or if a device is in it now.** The last one is
  for switches that don't tell their VLANs.
- **Ports are counted as `ListPorts` finds them:** where a cable goes in, with what the LAG has for its members. A
  port that has a VLAN both ways counts as untagged. So the two numbers together are how many ports the list has.
- **Devices are those that are on a port in it now,** as on the map. A search for the VLAN also finds those that
  were in it when they were last seen, so it can find more.
- **Only switches in use count,** for this and for the list of ports. What's known of any other is from its last day.
- **All of it comes in one answer,** without pages: there are 4,094 VLANs at most, and a college has 200.
