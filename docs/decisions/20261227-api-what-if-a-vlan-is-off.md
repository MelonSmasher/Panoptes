# What if a VLAN is off

**Context.** Somebody wants to turn off a VLAN, or take it off one port. Who loses what? It's the pull's question for one
VLAN, but the pull's rules don't fit: whoever loses a VLAN can keep another one, and the cables alone lead nowhere in it.

**Decision.**

- **A VLAN is what's connected in it, and not a number.** From a switch that has it, it goes along the cables that have it at
  both ends. An end that lists other VLANs only, with nobody heard in this one, ends it. An end that lists nothing may go on:
  whoever is behind it "may" lose it.
- **It uses the wiring of the pull and none of its rules** (`vlan_off.go`). There's no larger part and no way by the cables alone.
- **On one port, another way only counts if it's certain:** it has the VLAN at both ends, and spanning tree forwards on whatever
  it adds. If only a blocked cable is left and there's one tree, they're cut off. Anything else is "may".
- **Who goes through a port is what the switches' tables say** at either end. If none tells, it's the switch behind it.
- **What a device keeps has to be a connection now, with an address there.** An address alone keeps nothing.
- **"Nobody would lose it" is only said if it's proven.** No answer calls a VLAN unused or safe to turn off.
- **Tables are only read in full at the two ends of the picked cable.** Each switch on the way has everybody in its own, and
  reading all of them was most of the time.
