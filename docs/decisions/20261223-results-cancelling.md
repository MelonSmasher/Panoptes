# Cancelling a scan

**Decision.** Somebody can cancel the scan of a device, whether it's running or about to. That's kept with the job
(`cancelled_at`), and each worker hears of the cancelled jobs in its address spaces when it asks what to leave alone, every 20
seconds. It ends the ones that it's doing and doesn't begin the others. A job that was cancelled is off the bus for good,
also if the worker is stopped in between.

- **What was found so far stays,** and the next scan is a whole interval later, as if the cancelled one had been done.
- **A cancelled job has the outcome `cancelled`,** whatever its worker calls it. It isn't one that was cut short or
  refused, so nothing is tried again soon because of it.
- **If it was done by the time the worker heard,** its result is true and counts like any other. The page says both. Only
  one thing is left out: no port counts as silent because of it.
- **A job that nobody has picked up, and one that's overdue or lost,** can be cancelled as well.

**Everything else that ends a scan needs no cancelling:** an exclusion, scanning switched off for a device or for a range. A
worker leaves those addresses alone within the same time, and also if it can't ask for 75 seconds.

**What it rules out.** It takes up to about a minute until the page says that it's cancelled: the worker asks every 20 seconds, and
then what's under way has to end. A worker from before this doesn't hear of it, and does the scan to its end.
