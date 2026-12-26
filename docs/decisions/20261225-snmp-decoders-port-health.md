# Errors and power at each port of a switch

**Context.** A worn cable shows in a switch's counters long before anybody complains, and a telephone that restarts may only lack
power. Both are in standard tables. But a switch works out every value with the same processor that it has for everything else, and
a counter says nothing on its own.

**Decision.**

- **Once an hour, a dozen values at a time, and with a pause after each answer** that's as long as the answer took. It's an extra (see
  snmp-decoders-extras), so a switch that struggles is asked once a day, and one that fails twice is left alone. It's never asked twice
  within 55 minutes, whatever anybody does. After a start of the switch, or of an eye that doesn't know when it last asked, that's an
  hour later at the earliest.
- **An eye that starts goes on from what the one before knew.** Eyes start with every update, which can be several times an hour. So the
  file that remembers what was too much for the eye also says when each switch was last asked, whether that was hard for it, and what the
  neighbors asked for. It's written before the first question, so being ended in the middle counts as having asked.
- **On for every switch, and off within a minute.** It began as something to turn on, until it had been measured on real switches, single ones and
  stacks: nothing of it shows in how busy they are. `panoptes port-health on|off` writes the eyes' configs in the same transaction. The eye stops
  between two questions, and doesn't read the switch anew because of it. After a restore, it's as it was in the backup.
- **Only for ports, by GET.** VLANs and LAGs count nothing of their own that matters here, and a switch can have more of those than of
  ports. A GET also never runs on into the next table, which can be one that a switch mustn't be asked for.
- **Nothing is counted if it isn't sure.** Not across a restart, not if a counter went down, not after a day and a half without
  a reading. That can cost an hour of errors, and never adds any. Until two readings have been compared, the page says nothing. The
  switch's uptime comes in the same question as the first errors, and a port has all of its numbers or none.
- **Which port a row of POWER-ETHERNET-MIB is about is worked out, and never guessed.** The standard leaves the numbers to the
  maker. Each known way is tried on the switch itself. It has to find another port for every row, and if two ways fit and differ,
  no power is shown. Neither is any if most ports that give some are down, or if the ports only fit by their numbers and those could
  be the ones within a module.
- **How much a port gives** comes from the maker's own table, which is one line in a list. Without that, there's still the class, and what
  the device there says over LLDP-MED that it asks for.
- **Somebody is told once a sound port goes bad:** 100 errors an hour or more, in three readings in a row, on a port that had
  fewer than 10 in the seven days before. A sound cable has next to none, so that's no chance. Whoever plugs something in causes a
  few within minutes, not for hours. A port that has always been bad is no news.

**What it rules out.** How busy a port is, its temperature and the like: that's what monitoring systems are for.
