# How full the ranges are

**Context.** The home page draws every address of a range, or every /24 of a larger one: whether
somebody has it, how many ports are open there, and whether it's new or wrong. It asks for that every
time it's opened, so it has to be quick.

**Decision.**

- **One call for all ranges, counted in Postgres.** The index has devices, and this is about addresses.
- **New means that the arrival was news,** and that the device was first seen less than 24 hours ago.
  What was there when a network was first looked at isn't new: otherwise everything is, on the first
  day. The definition is in package `arrivals`, for everyone who needs it. Of a device that others
  were merged into, the newest arrival says whether it was news, but its first one says since when
  it's known: an old laptop isn't new because of a nameless address that turned out to be it.
  The filter `new:`, the flag on results and in files, and this call reckon from the start of the
  same minute, so they always agree. `TestIntegrationNewIsTheSameEverywhere` compares them all.
- **Wrong is what needs somebody:** a vulnerability that's known to be exploited, a database without a
  login, or an address that several devices use.
- **A range that several eyes look at is there once.** The same one in another address space is
  another range.
- **An address that several devices use has no open ports,** because they could be anyone's, as on the
  devices' pages.
- **Virtual gateways don't count.** No device has their address.
- **The same few milliseconds matter each time:** the ranges are looked up one after another, and
  Postgres doesn't compile the query. Two indexes keep it from reading what every service answered.

**Measured** with 50 ranges on a busy machine: 7 ms with 500 devices, 48 ms with 5,000, and 0.4 s with
50,000 that have four open ports each.
