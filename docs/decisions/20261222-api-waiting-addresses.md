# Showing addresses that wait for a router

**Context.** A host behind a router answers a sweep, and only the router knows who it is. While
that router can't be read, the host has no device for up to a day (see the record about routers'
ARP caches). It has to be visible somewhere, or a new host could go unnoticed for as long.

**Decision.**

- **`DeviceService.ListWaitingAddresses` lists them,** by range and by router, for everyone who's
  signed in. Those that have waited for less than 15 minutes are left out, because every new host
  waits for a while. `PANOPTES_WAITING_AFTER` changes that.
- **The counts are always complete, and the list stops after 1000.** When a router with a large
  network behind it goes away, everything there that isn't known yet waits.
- **The lookup API says it from the first moment on,** because whoever asks about an address wants
  to know now. The answer has `waiting`, with the address space, the times and the routers.
- **For the lookup, a waiting address still has no device.** `GET` answers with 404 and an empty
  `results`, and `schema_version` stays 1: a 200 promises a result. If somebody had the address
  before, there's that stale result, with 200, and `waiting` next to it.
- **A key only hears of waiting addresses in its own address spaces.**

**What it rules out.** Making up a device for such an address, and searching for them: the search
index only has devices.
