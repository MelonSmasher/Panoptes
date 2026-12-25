# New devices in the index

**Context.** `new:true` finds the devices that are new, as package `arrivals` defines it: the arrival
was news, and the device was first seen less than 24 hours ago. The second half changes by itself.

**Decision.** A document has `arrived_at`: when the device was first seen, if that was news. Whoever
searches compares it with the time, so nothing is indexed again when a device stops being new.

It stays for as long as the device does, so that a search can find who arrived on a day long past. Only
the arrivals of the first two days after `first_seen` say whether it was news. So it doesn't change any
more when something that came later turns out to be the same device, and Postgres reads a few of the
device's own events, not all of them: about 30 ms for 1,000 devices, with 50,000 devices and 450,000 events.

**What it rules out.** Events are removed when they're old enough. A device whose arrival is gone from
them loses its `arrived_at` the next time that it's indexed, and then counts as one that was always there.

**An installation from before** builds a new index after the update, as after every change to the
documents, and searches the old one until that's done. The old one doesn't have `arrived_at`. So for
these minutes, `new:true` finds nothing, no result is marked as new, and `new:false` finds everything.
The strips on the home page count in Postgres and are right from the start. Searching by
`first_seen` works all along.
