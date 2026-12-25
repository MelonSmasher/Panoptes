# Devices as seen from some address spaces

**Context.** There's one device for each MAC address in an organization, whatever address spaces it
turns up in. Somebody who may only see some of them, such as a program with a lookup key, mustn't
learn from a device where else it is, or under which names.

**Decision.** `Postgres.DevicesWithin` reads devices as if there had never been any other address
spaces.

- **Postgres does it, not a function that cuts a document down.** The index doesn't have the
  address space of a name, a location, a MAC address or a site, and it isn't told when only that
  changes. A document could be out of date in just the way that matters.
- **Addresses, services, vulnerabilities, names, locations, eyes and what a switch says about
  itself** are there if they're from one of the address spaces.
- **A MAC address is there if it has been seen in one of them,** and its vendor with it. One that
  nobody has seen, such as that of a switch's port, is there if the switch is polled in one of them.
- **The name from reverse DNS is picked again.** The device has one, from any of its addresses, and
  it doesn't say which. Out of some address spaces, it's the one that the device would have without
  the other addresses. The same goes for the site, and for whether all MAC addresses are made up.
- **What has no address space stays:** the status, first and last seen, the type, tags, the name
  that a user gave it, and whether it's known.
- **A query that forgets about address spaces fails.** Every part of a device is read with the
  address spaces as an argument, and Postgres refuses one that a query doesn't use. Parts without an
  address space say so.

**What it can't bring back.** The inventory has one location for each MAC address and VLAN, and one
row for an announced service, with the address space where it was last. Whoever only sees an earlier
one sees none.

**Proof.** `TestIntegrationPropertyWithin` makes up inventories, writes each one in full and without
some address spaces, and compares what's read. Package `inventorytest` is there for other tests of
the same kind.
