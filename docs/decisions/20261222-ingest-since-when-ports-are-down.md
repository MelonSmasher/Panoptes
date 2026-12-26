# Since when a port is up or down

**Context.** "Which ports have been free for three months?" takes knowing when each one went down. A
switch is read every 15 minutes, so a change is only known to lie between two readings, and nothing is
known from before the first one. Most switches also say themselves when a port last changed
(`ifLastChange`). That's exact and goes back further, but only to the switch's last start.

**Decision.**

- **What's known is a span:** the port came into its state after one moment and by another. If the
  switch says when, that's within a second or so. If not, it's from one reading to the next: "between
  14:05 and 14:20". If the first moment isn't known, the port has been in that state at least since the
  second, and there's a reason for it: `start`, because the switch started then, or `first`, because it
  was first read then.
- **"The switch started" means the part of it that answers SNMP.** On some, that alone can restart.
  Then the port has been down for longer than it says, and never for less.
- **A last change is only as good as the switch's clock,** so the span gets wider the longer ago it
  was: a second for every three hours. Up to 20 minutes after the start, ports come into the state that
  they had before, so that counts as the start. After 497 days the clock starts over, and then a last
  change only says "at least since".
- **What was seen beats what the switch says.** Some never note a change, or have the same time for
  every port. A port that was up at the last reading, and that the switch says has been down for a
  month, shows that. From then on, nothing it says about that is used, and what followed from its word
  alone starts over at the first reading. The same goes for one that hasn't noted a change that was seen. What was
  seen also stays known as the moment after which a port came into its state, whatever happens in between. After an upgrade, it gets another chance. A switch that has
  0 for all of its ports says nothing.
- **A restart of the switch doesn't start anything over.** A port that's down before and after has been
  down all along, as far as anyone can tell.
- **Somebody who was there for a moment counts,** if the switch says so: a port that was down at both
  readings, and has changed in between, is down since then.
- **A reading that doesn't say how the ports are is no look at them.** Some switches fail at that for weeks, and
  answer everything else. Those ports are as good as missing.
- **A port that's missing for up to a day keeps what's known of it,** because one switch of a stack is
  gone for some minutes when it restarts. After that, it's a new one.
- **A long time without a reading starts the watching over.** If a switch wasn't read for more than a day,
  somebody could have used a port and left again. What was known from before only stays if the switch can
  account for that time: it has been running all along, and says when the port last changed. Otherwise the
  port is down since the switch started, if it says so, or since it was read again. Also with a switch that can
  tell, all that's older than the reading after it is only its word, so `first_read` is from then.
- **Each change is kept for two years,** in `port_changes`, with one row for each port and month. With
  a row for each change, most of it would be keys. At two changes on each working day, 10,000 ports
  were measured to take 234 MB in two years; with a row for each, it would be some 1.8 GB. A port that comes and goes all the time keeps its newest 500 of a month, and
  how many more there were.
- **There's no event and no alert for it.** Desks come and go all day.

**Serial numbers.** Each switch of a stack and each module has a row in `infrastructure_units`. The eye
asks once a day, so a reading without them says nothing. After 30 days without any, they're forgotten.

**Also:** ports of the types 62, 69 and 117 count as ports where a cable goes in. Older switches use
them for Fast and Gigabit Ethernet.

**Proof.** `TestPropertySinceWhen` makes up switches that are honest, silent or wrong, with restarts,
gaps and clocks that are off, and compares what's said with what happened. It ran on 3 million of them.
