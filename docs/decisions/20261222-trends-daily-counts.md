# Counting devices day by day

**Context.** People want to see how their network changes over months. The inventory only knows how
things are now, and the search index too, so somebody has to count while it's happening.

**Decision.**

- **The role `trends` counts, and keeps the numbers in Postgres:** one row for each series and day, with
  all of its values in it. They stay for two years, by `PANOPTES_TRENDS_KEPT_DAYS`.
- **A number is always devices, and always a whole day in UTC.** A device counts if it was seen at any time
  that day. A count at one moment would miss laptops that are off at midnight, and how many are stale at
  any moment mostly says what time it is.
- **Today is counted every hour,** and each count replaces the one before. The last one comes after the day
  has ended, once every eye that's online has told of the next one. If that takes more than two hours, the day
  stays incomplete. Searches also wait for the index: when the
  day is over, the counter compares the version of every device with the one in the index, and asks until the
  index has all of these or newer ones, and nobody who's gone. A number wouldn't do, because whoever turns up
  after midnight can stand in for somebody missing. A device whose document OpenSearch refuses for good isn't
  waited for. Searches don't find it either, and its page says so.
- **Who was seen on a day is written down,** as a row for each device and day, for two weeks. `last_seen` can't
  tell: a device that comes back at two minutes past midnight looks as if it had never left. If an eye that was
  offline tells of a day later, that day is counted again, but only what those rows can answer. What workers
  had found by then, nobody knows any more.
- **Nothing is made up.** A day that nobody counted has no numbers, and that isn't 0. If counting stopped in
  the middle of a day, the day says that it isn't complete. Values that were too rare to keep are unknown.
- **New means that the arrival was news,** as everywhere else: see package `arrivals`. What was there when
  somebody first looked at a network is counted by itself.
- **Gone means not seen for seven days.** Otherwise every weekend would look like an exodus.
- **Days with an eye outage have a list of the eyes,** and for how long. The numbers can't tell a device that
  left from one that nobody could see.
- **Built-in series come from Postgres, in one statement.** Each has a query that finds the same devices, and
  a property test holds the two to each other.
- **Tracked searches come from the index,** in the words that they were saved in. They count what they find at
  that moment. The last time, that's what was saved on that day, without devices that are newer. When a search
  is changed, its series goes on, with a mark on that day. One that can't be counted says why, and doesn't keep
  the others waiting.

**What it rules out.** Asking what a search would have found last year. That needs an index of the past.
