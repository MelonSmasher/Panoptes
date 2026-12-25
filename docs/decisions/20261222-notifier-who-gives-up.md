# Whoever gives up says so

**Context.** Whatever reads from a queue has to decide what to do with something that fails. Three
readers tried a few times and then dropped it, as long as the database answered. One with a full
disk does answer. So everything that came during that time was lost, alerts among it, and only the log
knew.

**Decision.**

- **What failed because of something else waits, for as long as that takes.** A full disk, a database
  that's away, a missing table or privilege: none of these is the message's fault.
- **What fails because of what's in it is put aside** after a few tries (`aside.ItsOwnFault` and
  `aside.Put`). It's kept for 30 days, and people get an alert. If it isn't clear whose fault it is, it's
  not the message's.
- **Nothing is dropped without somebody hearing of it.** The log doesn't count: nobody reads it before
  something is wrong.
- **Time counts from the first failure of that very thing,** and not by how often it was delivered. That
  number is already high after an outage of something else.

| Who | Gives up | Then |
|---|---|---|
| Ingest, on what eyes send | after 5 tries, if it's the message's fault | put aside |
| Ingest, on an answer that waits for its MAC, or a contest that goes on | after 3 tries on its own | put aside, and the next answer from there starts again |
| Results, on what workers find | after 20 tries, if it's the message's fault | put aside, and the job ends |
| Results, on a screenshot | after 15 minutes, if it can't be stored | the result counts without it, and the next scan takes another |
| Notifier, on an event | after 10 tries, if it's the event's fault. After 7 days, the bus forgets it | put aside |
| Notifier, on an alert's way to a channel | after 24 hours, or at once if trying again can't help | it's in the log of events, the other channels say so once a day, and it can be sent again |
| Any reader, on a message that brings it down | after 3 times | put aside |
| Worker, on a job | after 5 deliveries, or if it's too old | it says that it refuses, and the job is made anew after 10 minutes |
| Eye, on what it can't send | after 7 days, or if its disk is full | a gap marker says what's missing, and nobody counts as gone because of that |
| Indexer, on a document that OpenSearch refuses | at once | it's indexed without the details, and the device's page and the doctor say so |
| Relay, the queues for types and for vulnerabilities, alert rules | never | |

**What it rules out.** A new queue without a line in this table.
