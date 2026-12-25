# Visitors

**Context.** On a guests' Wi-Fi, every device is news, and none of it matters. But a visitor's laptop on
the office network does.

**Decision.**

- **A network is marked, not an eye's range.** `visitor_networks` has an address space and a CIDR, and the
  mark goes for everything in it, whoever looks at it.
- **An IPv6 network goes with the IPv4 networks beside it,** on the same interface of an eye, or of a router
  that's read. People mark the IPv4 network, and nobody declares the other one. If those beside it are of
  both kinds, it tells nothing. `network.placeAt` and the SQL function `visitor_network` say the same.
- **A device is a visitor as long as it has only been seen in such networks:** `devices.visitor_since`. The
  first sighting anywhere else makes an ordinary device of it, with a loud `device.new` and `joined_at`.
  It never goes the other way.
- **Where a sighting was made** is decided when it's taken in: by its address, or else by the ranges on
  the eye's interface, or by the VLAN that a switch names. An address in no network that anybody has
  configured tells nothing. That's how a visitor's IPv6 address doesn't make it ordinary. If nothing
  tells, the device is `unplaced`, and the first sighting that does decides.
- **Ask `is_visitor`, not the column.** It leaves out what means something to people (`is_kept`): a TV that's
  marked as known is no visitor, although it has only ever been on the guests' Wi-Fi.
- **Events about visitors are quiet,** and are marked `visitor`. `inventory.Tx` does that for whoever sends
  them. What's wrong with the network stays news: see `outbox.AboutOneDevice`.
- **Marking looks back.** Those that were only ever there become visitors, since the time of the mark.
  Taking the mark off sets `removed_at`; ingest makes ordinary devices of them, and deletes the row.
  Nobody hears of either.

**Rules out.** Deleting a row of `visitor_networks` directly: its visitors would stay visitors. And changing
`marked_at` later: what was first seen before it has a history that nobody has agreed to lose.
