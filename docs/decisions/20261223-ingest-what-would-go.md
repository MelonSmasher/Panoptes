# What would go with an old device

**Context.** No device is ever deleted. Before anything does that for real, people have to see what it would take. And
with some 60 tables that say something about devices, one is easily forgotten: then a MAC address stays for good, or
something still points to a device that's gone, and ingest fails for each message about that address.

**Decision.**

- **Package deletion has a list of every table,** and what becomes of its rows: they go, they change because they're
  about something else, or they stay, with the reason. A test fails for a new table, and for a new column that can hold
  a device, an address, JSON or bytes, until somebody has written that down. A text with a MAC address in it can't be
  told from other texts, so for that the test only asks.
- **`panoptes old-devices` counts,** in a transaction that can't write. It also says what it would be later, if nobody saw
  any device again.
- **Old is 800 days without a sighting, and 450 with a randomized MAC address,** unless somebody sets other days. What people have goes by the year. Only
  hidden devices count. What means something to people stays (`is_kept`), and so does what an alert of the last 30 days,
  one that's still on its way, or a rule that still matches is about.
- **If another device has the same MAC address,** only what's known to be this one's goes. Switches don't say in which
  address space a port is, so with those, nothing does.
