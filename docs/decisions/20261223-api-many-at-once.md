# Changing many devices at once

**Context.** Somebody who has found 300 phones wants to give all of them a tag, or say that they belong here, and
not open 300 pages for it. And whoever does that by mistake wants it back as it was.

**Decision.**

- **It's always about certain devices, by their IDs,** and never about a query. While somebody reads "312 devices",
  one can go and another one come, and it's still 312. So `ListFound` returns the IDs of what a query finds, up to
  1,000, and `UpdateDevices` takes nothing else.
- **It adds one tag, takes one off, or says whether they belong here.** It never replaces all tags of a device. Tags
  aren't told apart by case. That goes by lower case and nothing else, as the search index has it. Other rules see some
  letters differently: to one of Go's, σ and ς are the same.
- **All or nothing, in one transaction.** Devices are locked in the order that ingest locks them in, and looked up again
  once they're locked, because one can have become part of another meanwhile, or stopped being that. If Postgres ends the transaction because it
  and ingest wait for each other, it's tried again, up to four times. Hidden devices are left out, and named.
- **What it really changed is in `device_batches` and `device_batch_changes`.** The log of changes has one entry with how many
  there were, and with the tag, which it doesn't say for a single device. It can't hold more: its details have 7,000 bytes. The search index hears of each device, and there's no event
  for each, because nothing listens for those.
- **It can be undone for 30 days, once,** by any editor. A day later, ingest's timer deletes the list of devices, and
  what's left is how many there were, for the timeline.
- **Undoing leaves alone what isn't clearly the same any more:** a device for which somebody has said something about the
  same tag or about "belongs here" since, also if that came to the same in the end, and one that has been merged or split
  since. What's said about that one can come from the other. It's told by which devices are part of it, and by how
  many decisions there are about it. The time of a merge wouldn't do, because it can be that of the evidence.
- **It leaves alone what somebody else has said too.** Sam says of 300 devices that they belong here, and Kit then says it of
  five of them, and reads "5 did already". If Sam takes it back, Kit's five stay. So it's noted that somebody has said it,
  although nothing was different. The timeline doesn't have that. It counts no matter who says it, and until they take it
  back. So if the answer to a change gets lost, and somebody presses the button again, the first one can't be undone any
  more: they've said it twice.
- **"Later" goes by a number that only goes up,** and not by the time. A clock can be set back, and two servers' clocks differ.
  Whoever changes a device has its lock, so the numbers are in the order in which it happened.
- **A change to 10 devices counts as one** towards the 2,000 that a user can make at once, because each of them leaves rows
  that stay. If Postgres ends a try and it's made again, that counts once.

**Measured** with 20,000 devices, and 1,000 of them changed at once: it takes 0.2 to 0.3 seconds, and undoing it 0.1 to 0.3. Ingest waits for
that long if it has news of one of them. Each device and change leaves about 400 bytes.

**Rules out.** A form with a query and the number of devices that it should find, for the reason above. And going by the version of
a device to tell whether it was changed since: ingest raises that every quarter of an hour.
