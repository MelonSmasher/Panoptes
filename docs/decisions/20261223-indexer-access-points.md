# Which access point a device is connected through

**Context.** People want to know which device is on which access point, whoever made it. Most access
points don't say who's connected to them, at least not in a standard way. But the switch has their
wireless devices on the port that the access point is plugged into, and access points announce
themselves there over LLDP or CDP.

**Decision.**

- **Three SQL functions decide it for everyone:** `is_access_point`, `announced_on_port` and
  `connected_through`. Ingest, the indexer and the api ask them, so an alert, a search and a page
  can't disagree.
- **What makes an access point:** its type, if it's known. Otherwise all of its neighbors have to
  call it one, or its own announcement does if it isn't polled.
- **Only one may announce itself on the port.** With two, something is in between that keeps
  quiet, and nobody knows which way it goes from there. Then there's no access point.
- **One that's polled but doesn't announce itself** counts by its own address on the port.
- **One that knows its devices itself** has them on its own ports, and is their access point too.
- **The filter `ap:`** has the result, by the name in the settings or the ID. `lldp.name:` stays what it
  was: whatever is announced on the port, in its own words. That can be a telephone or the device itself,
  is often a name like the one that the maker gave it, and several access points can have the same.

**What it doesn't say.** That a device is on Wi-Fi. It can be plugged into the access point, be
connected to another one behind it, or share a small switch with it that nobody hears of. Only an
access point that has the device on a radio of its own in its table proves it.
