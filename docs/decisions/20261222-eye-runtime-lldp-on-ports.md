# Listening on the port below a VLAN interface

**Context.** LLDP and CDP frames have no VLAN tag, so they only show up on the physical port
that carries the VLANs. hostguard often doesn't list that port, because the host has no address
on it. Everywhere else, an eye collects only on interfaces that hostguard lists.

**Decision.**

- An eye listens for LLDP and CDP on the port below every VLAN interface that hostguard lists.
  Nobody has to add the port to hostguard's configuration.
- It captures nothing else there, and it never sends anything on it. The capture filter only lets
  those two through, and the engine takes no other protocol for an interface without an address
  space.
- When hostguard stops listing the VLAN interface, or its status isn't good, that ends too.
- If it can't listen there, that's a warning. It collects everything else all the same.
- With stacked VLANs, it's the port at the bottom.

**What it rules out.** Sweeps, probes and queries on such a port. A range on the port itself needs
hostguard to list it, like any other.
