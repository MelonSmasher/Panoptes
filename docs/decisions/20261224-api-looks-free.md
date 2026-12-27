# When an address looks free

**Context.** The page of a range says since when nobody has answered at an address. People want to know which one they can
take. Whoever is told that wrongly has two devices with one address, and an outage.

**Decision.** An address "looks free" if all of this holds. It never says "free", and what isn't known counts against it.

- **30 days count,** the last one yesterday or today. A day counts if complete sweeps taking at most an hour ended in three of
  its quarters, in UTC, while nothing answered for others. After more than 3 days without one that counts, 7 have to come.
  Every configured eye covering the address needs its own, even one with no sweeps left.
- **It's been the same network:** the eye was in the same place, and at least half of the smaller day's hosts in the shared
  KMV sample window (up to 64 MAC hashes) were there on the other day too. All kept sweep history (400 days) is read so
  network moves and gateway MAC changes are checked past the 30 counted days across arbitrary offline gaps, count from their
  day (including the day of a declaration), and days without a place or host sample don't move a change to an earlier day. If
  kept sweep history has no comparable sweep (with a place, and for attached ranges a host sample) from before a declaration,
  the declaration doesn't count until somebody confirms it.
- **No sign of anybody on these days,** of any kind: also from a router, however old its entry is, from DHCP, or from others
  who ask for it.
- **What DHCP gives out was said,** within the last year (strictly less than the 400 days of kept history, so a declaration
  never outlives the evidence that could contradict it), and nothing speaks against it since: no unknown or revoked DHCP
  server heard since (`last_seen`, kept for 400 days in `dhcp_servers` — up from 90 days, ~4.4× retention; `maxServers = 20`
  new servers per segment per day bounds worst-case growth to ~8,000 rows / ~1 MB per segment under sustained spoofing, and a
  handful of rows in normal operation), no address given out outside the part on or after the day it was said, and no network
  move on or after that day.
- **If nobody has said it, or that doesn't count any more, the servers' own lists do.** An address looks free by them only if every
  DHCP server that's known for its network has said everything about that network, completely and within the hour. Whatever is
  missing, half, old or contradictory means that it doesn't look free.
  - A server has said everything about a network (`dhcp_scopes.complete_at`) once all parts of one list are there, that list has its
    range and could read its leases, and nothing about it has changed since. A trigger takes that back, so an older version that
    still runs during an update does too.
  - What it gives out is its range, without what it leaves out, and with what it sets aside. If it doesn't say what it leaves out,
    that's nothing. A network that's switched off says nothing, but that has to be said within the hour as well.
  - A server is known for a network if it has ever described it and is still there, if an eye has heard it there within 30 days, if it
    has leases there, or as the partner of another one. One that an eye hears is only excused where its own list says everything.
  - `looksfree.Lists` decides all of that. The API only reads what's known.
- **It's no gateway and no DNS server** that DHCP gives to devices in any network, by a server's list or as an eye has heard it.
  Such an address is somebody's, whether it answers or not, and nobody can reserve it. A gateway from a list also counts as a router
  of that network, and if nobody reads it, nobody can ask it whom it knows.
- **The address is one that a host can have,** in a real network (`/30` or larger) that an eye or an in-service router has an
  interface in, and never the first or last address of any containing network.
- **Behind a router:** a sweep only counts if every expected context of every router of that network was read in the hour
  after it ended, and hadn't started since the hour before it ended. A configured polled router stays expected even after its
  last `router_days` row expires. For each real network separately, the routers have to list eight of ten that answered on
  that day (at least three answering). A quiet day with fewer than three responders simply doesn't count; it doesn't veto 30
  other good days. On the current UTC day, router coverage isn't judged until the first router reading of the day or 02:00
  UTC, whichever comes first.
- **In the eye's own network:** nobody may be hidden from it. A host is, if a router reached it before and after a sweep that
  it didn't answer (including late-arriving sweeps). From three on that are one in ten of those listed, it's all of the range.
  Only dynamic IPv4 `REACHABLE` entries mark a router context as able to tell. If no router can tell (or for days before a
  router began telling after an upgrade), an editor can say that all devices reach each other. That holds for 90 days while
  three others answer each day, and ends if the network or gateway MAC changes on or after that day or any hidden host is
  found.
- **Virtual gateways:** active virtual gateways (seen in the last 30 days) on the enclosing network require at least two read
  routers on that subnet, whatever the number of shared addresses (so an active-active pair sharing several VIPs works). On
  attached ranges, only virtual gateways named as a gateway count, so non-gateway VRRP service VIPs don't block single-router
  networks.

**"Reachable" is the router's own word,** and only dynamic IPv4 `REACHABLE` entries count for being hidden and for marking
`router_days.told`. Most entries are remembered: the host may be long gone. Somebody who comes by between two sweeps isn't
hidden either, so it takes the same MAC address before and after, at most 70 minutes apart.

**It begins with the upgrade.** Who's hidden, and when routers have started, is only written down from now on, and the
migration clears pre-upgrade `range_days.named` bits (which recorded when sweeps began rather than ended). In the eye's own
network, an editor's word that all devices reach each other can bridge the first 30 days until the router has a full month of
reachability data, and the page says whose word it relies on.

**The page says what's missing,** in the same order for the whole range, and discloses when a result relies on an editor's
word. **Nothing else uses this answer.**

**Known limits.** What's been off for the whole month can't be seen, unless others ask for it. A second router that nobody
names only shows by what the others don't list. Without per-VIP router ownership, Panoptes can't tell which routers own a
particular virtual gateway: a second virtual-gateway pair that nobody reads can't be told from the count of read routers on
the subnet alone, and shows only by what the read routers don't list. If somebody empties a router's cache by hand, nobody
hears of it.
