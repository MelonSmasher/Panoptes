# The topology map

**Context.** The map shows how a site's switches are wired and how many devices hang off each port. A
browser has to draw it, and most of it is what devices say about themselves.

**Decision.**

- **One site at a time,** with devices only as counts per port and VLAN. There are limits for nodes, links,
  ports and VLANs, and the answer says how much is missing. A port's query finds its devices.
- **A link goes by its two ports, or by its two LAGs.** The cables of a LAG are one link.
- **It says who says so.** A link that only one end hears looks different, and so does one that's known from
  forwarding tables alone, one that's over, and a switch that hasn't answered.
- **Two switches that announce nothing are linked** if their forwarding tables have each other, and no third
  one that's polled is behind both of these ports. So there's nothing between them, and nothing hangs off
  the way, as far as anybody can tell. If somebody else has the two on different ports, there's no link.
- **Switches, routers and access points that nobody polls are nodes too,** by the same rules as the
  suggestions. Phones and hosts are only named on their port.
- **A switch at another site** is there if something here is connected to it, without its ports.
- **Eyes are nodes** if they hear a switch themselves.
- **It's put together from one moment in Postgres** by a function without a database, `drawMap`, so that its
  rules can be tested on any wiring.

**What it rules out.** One map of everything, and a map of the past.
