# Searching for how a device's switch port runs

Switches say of each port how fast it runs, in which duplex mode, and what somebody has written on it. They also say when they started.
All of that was read and stored, and nobody could search for it.

- **`port.speed:`** is in Mbit/s, so `port.speed:<1000` finds what runs slower than a gigabit. `100M` and `2.5G` are other spellings.
- **`port.duplex:`** is half or full.
- **`port.description:`** is found by a part of a word, as names are, and bare words look there too. Nothing in it is taken for a domain,
  so `114` finds "2.114".
- **`uptime:`** is in days. A date is refused: "more than January" would mean less time, not more.

## Whose port it is

These are only about a device that's plugged into the port itself. Whoever is connected through an access point or another polled
device has another connection than its cable, and what's behind several of them could be anywhere. The device's page says "plugged in at"
for exactly the same ones. An uplink has no devices of its own, so it never counts.

A location stays when its host is unplugged, and somebody else can have the port by then. So speed and mode only count for a device
that the switch has seen there since the link came up (`inventory.SeenSinceUp`). Whether the switch has it in its table at the moment isn't
good enough: a printer that says something once an hour is gone from there most of the time.

A LAG that doesn't say it itself is as fast as its members together, and one of them in half-duplex mode is enough.

## When a device is indexed again

Ports are read all the time, and nearly nothing about them changes. Ingest compares what the index has of a port, and nothing else:
speed and mode while it's up, and what's written on it. A port that's down can say what it likes. The other reason is that somebody is seen on
a port for the first time since its link came up, or hasn't been seen since. Tests hold it to both: thousands of ports without news
lead to no trigger at all, and whatever happens, no document stays behind.

## How long gear has been running

The clock of SNMP starts over after 497 days. Many devices have a second one, and then it's known how often that has happened. For the
others, a start that's 497 days later than the one before is the same start. One that's read for the first time after that seems younger
than it is, and there's no way to tell.
