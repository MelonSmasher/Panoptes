# The eye asks for the address that a DHCP request names

**Context.** A host that joins a network asks a DHCP server for an address, and everybody hears that. The server's answer
often goes to the host alone, and some hosts never say after that which address they have. Such a host was in the
inventory at once, but without an address, and so without a scan, until a router's ARP cache was read or a sweep came
by. That took 172 seconds for a container that was measured, and can take half an hour without a router.

**Decision.** Two seconds after a DHCP request, the eye asks by ARP who has the address that the request names, and once
more 30 seconds later if nobody has answered.

- **Only the answer counts.** The request itself is no proof, since the server can refuse it. If another MAC answers,
  that's who has the address.
- **It doesn't ask** if anybody has shown in the meantime that they have the address, which most hosts do by themselves.
- **Only for addresses in one of the eye's ranges on that interface,** and never for an excluded one or the eye's own.
  Not on an interface where the eye is only to listen, nor where it doesn't listen for ARP. What a relay passes on is
  about a host on another network, so it doesn't count.
- **A phone that comes from another network asks for its old address first,** is told no, and then asks for a new one. So an
  address that's in none of the ranges doesn't count at all, and another one takes the place of the one before.
- **Anybody can make up requests.** For each MAC, three addresses count in ten minutes, each once, 1,024 MACs are remembered for an
  interface, and no more than 5 addresses are asked for in a second. It all counts towards the interface's rate, and
  gets a tenth of that at most.

**What it rules out.** A host whose request the eye doesn't hear, such as one behind a relay, still waits for a sweep or
for its router.
