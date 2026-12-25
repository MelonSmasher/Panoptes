# A key for scripts

**Context.** People want to ask the same questions from a script as on the search page: for a report each night, or to compare
Panoptes with another list. A lookup key only says who has an address. A person's session is too much for a script, and ends.

**Decision.** An administrator makes a key that reads what a viewer can search, in all address spaces, and nothing else:
`/api/v1/search`, `/api/v1/count`, `/api/v1/devices/{id}`, and `/api/v1/search/export` as CSV.

- **Each filter says whether a key may use it.** One that nobody has decided about isn't there for a key at all, for bare
  words either. So nothing tells what a key isn't for: no count, no order, no mistake. Vulnerabilities and notes take a
  tick each. Text from pictures and `all:` are never there.
- **The answers have a form of their own,** and not the index's. Fields and columns are only added. Anything else is a v2.
- **Going through the pages gets each device once that the query finds the whole time,** because they're in the order of their
  IDs. It's no picture of one moment. An export is.
- **A file can say that it's complete:** with `end=1`, the last row has how many came, and it's only there if all did.
- **A key works until somebody revokes it,** or until a date if one was set. After 180 days without use it's asleep, and an
  administrator can wake it. Before anything leaves, and between the pages of an export, it's checked again.
- **Scripts can't get in people's way:** 4 of the 16 searches at once are for them, 1 of the 4 exports, and 60 requests a minute
  for each key.
- **What they ask is kept for 90 days,** with the key and the address it came from.

**What it rules out.** Keys for some address spaces only: the index can't say where a name or a switch port is from, and
leaving out all devices that are in several would leave out laptops. A key that changes anything.

**Known.** If scans found more than 32 MB of answers on a device, the oldest are left out when it's loaded, and text from
pictures counts for that. So for such a device, a key could see that there's something.
