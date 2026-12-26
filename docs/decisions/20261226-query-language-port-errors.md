# Finding ports with errors

A worn cable shows in the errors that its switch counts. Each port's page has said so since switches are asked for them, but nobody could look for
the ports that have any.

- **`port.errors:>100`** finds devices by the errors of the switch port that they're plugged into. It goes by the same rules as `port.speed`: only for
  whoever is plugged in there itself, and has been seen there since the link came up. The members of a LAG count together.
- **The page of all ports** has "with errors since yesterday" beside what else people ask for, and lists them with the worst first. If there's none, it
  isn't offered: nobody has to be asking the switches, so "none" could mean two things. The question is asked whenever
  somebody opens the page, so it begins with the few ports that have any, by an index on the day.

## Seven days, and yesterday

A search goes by the last seven days with today. A cable that's only used on workdays is still found on a Monday. The pages say "since
yesterday", because whoever has just changed a cable wants to see whether that has helped.

## When a device is indexed again

- **A port has new errors.** That's known once an hour, and only a few ports have any. It touches who is plugged in there, and doesn't have the wiring worked
  out again: nothing about that has changed.
- **A day drops out of the seven.** Nothing happens then that anybody would notice. So ingest looks once a day for the ports that had errors on it. It only
  remembers in memory that it has. After a start it goes back over one more week, which costs a few hundred documents at most, and also makes up for the time
  that it wasn't running.

Ports without new errors lead to no trigger at all, and a test holds it to that.

## Numbers that are too large

The index has 32 bits for a number, and OpenSearch refuses a whole document if one of them doesn't fit. A port that's really broken can have
more errors than that in a week, and some switches say the largest number there is if they don't know how fast a port runs. The device would
then be gone from every search. So every number is capped where the document is made, and a test tries the largest one for each.
