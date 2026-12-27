# In which order devices are scanned

**Context.** A device was scanned when it was its turn: what a person had asked for came first, and then whatever had
been due for the longest time. So a new device came last. Up to twice as many jobs were out as the workers had places
for, and the ones that waited on the bus couldn't be put in another order any more.

**Decision.**

- **The order:** what a person asked for, new devices, devices whose address has changed, and then everything else by
  when it was due. Of every five jobs, one goes to whatever has been due for the longest time, so nothing starves.
- **New is a device that has never been scanned, and whose arrival was news.** The reason in the schedule doesn't say
  that: a new device is often heard before it has an address, and then its first address counts as a change. What's
  there when a network, an eye or a router is new isn't news. A job that was refused is no scan.
- **Sites take turns.** All of this is the order at one site. A free place goes to the site that has the fewest jobs out,
  and if that's the same, to the one whose jobs have taken the least time for as long as somebody has been waiting
  there. A site that begins to wait starts level with the one that has had the least, and changes nothing between the
  others. So a new site with a thousand devices doesn't keep them waiting, and neither does one whose scans take long.
  Jobs that are out aren't interrupted, so there's a wait for the first of them to end. If only one site has devices
  that are due, it gets all places. What a person asked for comes before all sites, but for one job in five.
- **A network that nobody gets into** is one whose last five jobs were refused. Those come back at once, so its site
  would always have the fewest jobs out. Its devices get what everybody else leaves, and one of them has its turn every
  two minutes. The site's other networks go on.
- **No more jobs are out than the workers have places,** and what isn't new gets one place less than there are, but
  at least one. So everything that waits is one line in the schedule and nothing waits on the bus. That's also the
  ceiling for all that waits. As soon as a job has ended, the next one goes out.
- **A worker says how many places it has** (`workers.places`), and one that doesn't yet counts as having four.
  `workers.jobs` is something else: how many it was doing when it last said so. **Places count if their worker has
  reported within 2 minutes.** Address spaces with the same workers share their
  places. Where workers share only some of their address spaces, there may be no free place. A job counts until it has
  ended or is lost, and so does one that a stopped worker gave back, since it starts again in a few seconds. One lock for each organization while counting.
- **Limits, since anybody can make up devices:** for each network 30 new ones at once and 60 more an hour go first,
  and for the whole organization 100 an hour, without the first 5 an hour of each network. A network is a range, or
  else a /24 or a /64. Whatever is over that is due like any other device.
- **People hear of it once** when a network has used that up, and also when new devices keep coming for hours
  (120, and 20 more an hour), because whoever makes up one a minute never uses up the first. They hear of it again
  after a day at the earliest, and only if there has been plenty in between.
- **A new device waits 2 seconds** after its first address, and so does one whose address has changed. Then IPv4 and
  IPv6 go into one job. In an installation in use, a second address of the other kind came within 2 seconds 12 times
  out of 14, never between 2 and 5, and otherwise after more than a minute. Whoever is later gets a scan of their own.

**What it rules out.** With four places, ordinary scans have three of them unless new devices need them, so a day's
scans take up to a third longer. A second queue on the bus would avoid that, and takes changes to the bus and to
every worker.
