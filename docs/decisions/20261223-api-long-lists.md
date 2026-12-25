# How much of a device's vulnerabilities is in one answer

**Context.** MySQL that only says "8.0" has 963 CVEs, and a scan looks at up to 256 open ports. A device that
offers it on each has 246,528 matches. Its page never opened: the answer ran into the limit of 30 seconds.
With 16 ports, it was 9.6 MB.

**Decision.**

- **An answer has up to 100 vulnerabilities, with up to 10 matches each.** What isn't suppressed and likely comes
  first, so what's left out matters least.
- **All that are known to be exploited are in the first answer,** however many there are. Nobody may have to turn
  a page for those.
- **Every answer says how much there is:** the vulnerabilities in all, by kind, the matches of each, every port
  where one is open, and every port with an exploited one. Whoever shows a list says what isn't in it.
- **The rest can be asked for:** the next ones with a cursor, and all matches of one with its ID.
- **The database counts.** Only what goes into the answer is read into memory: 23 MB for that device.

**How it was checked.** With the real records of MySQL, that device's first answer is 0.85 MB as JSON. It took 1.2 to
2.5 seconds on a busy machine, with and without statistics, and with plans made without looking at the values.

**What it rules out.** Sorting a device's vulnerabilities in the browser alone.
