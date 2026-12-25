# The most common ports come first when somebody waits

**Context.** A scan of a device that answers takes about half a minute, and the worker sent everything at the end. In
the lab, a new device was on its way to being scanned after a second, and its first port was on the page after 28.

**Decision.**

- **A job can name ports to try first** (`first_tcp_ports`): about 100 that most devices have open, and those that
  this one announces. The server names them when somebody waits: for a new device, another address, or a scan that a
  person asked for. Not for the daily scans, since what's sent first is stored twice.
- **The worker sends the open ones of them as soon as it knows what they are.** One that takes longer than 5 seconds
  to say so is left for the end. On all of a device's addresses, they come before any other port.
- **That part says nothing about any other port,** not even that it was tried. Whether a port that didn't answer is
  worth a word depends on whether the host answers at all, and that's only known at the end.
- **The last part has everything, with those ports again,** now with their screenshots. So it doesn't matter if the
  first part gets lost, and nothing is told twice.
- **It's still one job and one run.** A quick job of its own would end the first look at a device, start counting
  silence anew, and move the next scan.
- **An address space without jobs doesn't keep a place while it waits for one,** unless there are enough places for
  all. It looks twice a second instead. Otherwise, it would keep the place that's free for new devices for up to 5
  seconds.

**Older workers** don't know the field, and send everything at the end, as before.

**With answers in place of others.** Whether a port really is the device's is only known at the end, by comparing it with
addresses that nobody has. So the first part leaves out what may not be: ports without words, those that are remembered,
and usual ones such as 53 or 80 unless both free addresses have them silent or closed.
