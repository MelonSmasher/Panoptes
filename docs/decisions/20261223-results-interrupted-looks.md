# A scan that's interrupted by an update isn't over

**Context.** If a worker is stopped, such as for an update, it sends what it has found and gives the job back to the
message bus, and does it again once it's there. The scan counted as cut short all the same. Two of those in a row are as
good as a complete one, since some devices never get done in time. So after two updates in a row, the first look at a
device was over, and what the scan found when it went on was told as news.

**Decision.** The worker says that it gave the job back (`given_back`). Then the job goes on being out: what was found so
far is stored, and nothing else happens. It takes up a place, there's no second scan of the device next to it, and a
first look stays the first. It ends when a run of it gets to the end, or when it counts as lost.

**What it rules out.** If no worker ever comes back, the device is due again once the job counts as lost, which can take
two hours. Workers from before this don't say that they gave a job back, so for them it's as it was.
