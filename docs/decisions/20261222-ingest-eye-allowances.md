# How much an eye may send

**Context.** Much of what an eye sends is stored, and what's left of a run stays as long as the history. An
eye that's broken, or in the wrong hands, could fill the disk that all of Panoptes is on.

**Decision.**

- **Each eye has an allowance in bytes** that fills up again over time. After what it may send at once,
  it's 200 MiB an hour, and 48 MiB more for each switch that the eye is told to poll. `eye_allowances`
  can give an eye limits of its own. A message costs its size and 1 KiB, and what
  it changes costs more (see 20261223-ingest-paying-for-changes.md).
- **At once, it's nine times what an outbox holds**, 4.5 GiB, so an eye that was cut off for days can
  deliver everything. That's so much because of the 1 KiB: the smallest messages take 160 bytes in the
  outbox, and a full one of those costs 3.9 GiB.
- **Where the numbers are from.** In a simulated company, an eye with 1,000 hosts and 26 switches sent
  4.4 MB in 15,700 messages in its busiest hour, which costs 20 MB. The tables of switches grow with
  the hosts times the switches: for 5,000 hosts and 125 switches it is up to about 600 MB an hour.
  That one hasn't been measured.
- **What an eye overhears has allowances of its own**, one for each interface that its ranges are on,
  and one for all others together. They're as large as the eye's, without the part for switches. Any
  host can make its eye overhear up to 200 events a second, which is more than any allowance lets
  through. That may cost the eye what it overhears there, and nothing else: its gap doesn't count for
  runs, so sweeps still tell what's gone.
- **All interfaces of an eye together get what one of them gets**, because what they overhear comes out
  of one outbox. Otherwise a stolen eye that listens on 20 networks could send 20 times as much. An
  interface that nobody has given the eye a range on has no allowance of its own.
- **Each interface keeps a share of its own.** That's 200 MiB an hour, divided by how many there are, and
  it doesn't count against what they share. So floods on two networks don't silence the others. With
  it, an eye can send up to 400 MiB an hour of what it overhears, on however many interfaces.
- **An eye that has nothing left is paused for 15 minutes.** What the bus receives from it in that time
  is dropped before it's read. Slowing it down instead would leave its messages in the stream that all
  eyes share.
- **A pause is a gap.** Its silence means nothing, from the time of the oldest message that was dropped.
  It's only about that eye: what another eye doesn't find in the same network is still gone.
- **All of it goes by when the bus received a message**, and it's in the database. So a message that's
  delivered again has the same fate, also after a restart, and is charged for once. `eye_charges` has the
  messages that the bus could still deliver again.
- **The lists of a run are limited to what can mean something** in its range, and are dropped 8 days after
  the run arrived. An outbox holds messages for 7. The absence rules decide by a run when it arrives,
  but can look back as far as the oldest quiet address. So they leave out runs without their lists:
  what such a run skipped would look like a miss. That can only make things take longer to be gone.

**Rules out.** An allowance per message or per kind of observation, and one that an eye can say itself.
