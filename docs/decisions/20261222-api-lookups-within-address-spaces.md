# What a lookup key learns about devices that are in several address spaces

**Context.** A lookup key is for some address spaces. It could only look up addresses there, but the
answer then described the whole device: its names, MAC addresses, site and switch ports, wherever
they were from. So a key for one site could tell where a laptop is plugged in at another one.

**Decision.**

- **An answer has what's known of the device in the key's address spaces,** and what has no address
  space: its status, tags, the name that a user gave it, whether it's known, and when it was first
  and last seen. See the decision about devices within address spaces for how they're read. It goes
  by all of the key's address spaces, not only the one that a request is about.
- **A key for only some address spaces never gets its answers from the search index,** because that
  can't tell what's from where. A request for 1000 addresses then takes a few tenths of a second
  instead of one. A key for all of them still uses the index.
- **The `ETag` of such an answer goes by what it says,** not by the version of the device. That goes
  up with what's new anywhere, so a program could have watched for it. As before, a new time alone
  doesn't change the tag.
- **An address that waits for a router** names only routers that are in the key's address spaces
  themselves. One router can have the hosts of several.

**Also fixed:** switch ports were missing from an answer whenever the device came out of the index.

**Proof.** `TestIntegrationPropertyLookupWithin` makes up inventories. A key for some address spaces
has to get the very answer that a key for everything gets out of an inventory that never had the
others, and nobody's answer may depend on whether the index has the device.
