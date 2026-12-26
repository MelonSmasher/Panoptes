# What a switch is only asked for if it has time to spare

**Context.** When a port last changed, its duplex mode, and the serial numbers of a stack are good to
know, and nothing depends on them. A list of interfaces does matter: without it, nobody can tell which
port a host is on. So the first must never get in the way of the second.

**Decision.**

- **They come last in a run, and can't spoil it.** They have a time limit of a fifth of what the run
  has taken so far, between 2 and 10 seconds, and a budget of their own. If something goes wrong, that's
  the end of them. The run is complete all the same, and there's no error, because there's nothing that
  anybody has to fix.
- **After two failures in a row, the device is left alone** with that table for a day.
- **A switch that struggles is asked once a day.** That's one whose run has taken more than 20 seconds,
  that had to be asked again more than twice, or that couldn't serve one of its tables.
- **`ifLastChange` only comes together with the clock that it goes by,** which is read right after it.
- **What a device is made of is read once a day, and after a restart,** a minute after its interfaces. A chassis can have thousands of parts, and nearly all are sensors, slots and fans. So the
  eye reads which part is what, and then asks only about each chassis, stack and module: up to 64 and
  192 of them. It's all of them or nothing. With half of the list, a switch would seem to have left its
  stack.
- **Synology, QNAP and Sophos have their version in a place of their own,** and an eye reads it along with that. It only asks there if
  something else has shown who made the device, and the center tells it so. Otherwise every Linux computer with a login would be asked, because
  that's what such devices call themselves. The places are in `internal/singlemib/makers`. The same goes for storage that's read by itself:
  every five minutes for its volumes, and once a day for this. If nothing comes back, or the device goes down over the question, it's asked
  once more that day. Network gear keeps the version that it has said last.
- **Whoever wants a device read now gets all of it,** also what's only read once a day.

**What real switches say** (from published recordings). Out
of 45 kinds that have `ifLastChange`, five have 0 for every port, although some ports are up. A few have
times that are later than now. Ports settle up to 18 minutes after a switch starts. Nearly all switches
that have ENTITY-MIB list every member of a stack as a chassis with a serial number. Some keep places
for members that aren't there, which are left out. And some have no chassis at all, only a module.
