# What eyes are told, and how the api hears from them

**Context.** Administrators say where eyes collect and how often. The eyes, ingest and the api all
have to go by the same answer, and an eye that misses a change could touch what it mustn't.

**Decision.**

- **Whoever changes something that's in an eye's config writes the new config in the same
  transaction,** with `server.Configs.Write`. Call `server.LockSettings` first, before reading what
  the change depends on. Enrolling takes the same lock, so a new eye can't miss an exclusion.
- **How a range is collected is in columns of `ranges`,** and their defaults are the defaults
  everywhere. The view `range_schedules` says which methods run on which range, and how often. The
  config and ingest both read that view. In the config, a method that isn't mentioned runs at its
  default interval, so the api writes "off" for the ones that don't run.
- **Two ranges in one address space don't overlap,** except that two eyes may cover exactly the same
  network. All ranges on one interface are in one address space.
- **An eye has to be able to finish its sweeps in time when nothing answers.** The numbers behind that
  are in `internal/api/plan.go`, and come from how `internal/collect` paces itself. Whoever changes
  one has to change the other.
- **Only routed ranges have to be private or declared as owned.** An attached range can't leave the
  segment, and IPv6 segments have public addresses as a rule.
- **Heartbeats go to one api process each,** by a NATS queue group. If they come faster than they can
  be stored, only an eye's newest one counts. The latest is kept whole in `eye_heartbeats`, and
  `eye_collector_status` has what queries need of it. It calls neighbor discovery `nd`, as ingest does.
- **A new name for a site, an address space or an eye** gives every device that shows it a new version
  and an index trigger, in the same transaction.

**What it rules out.** Changing ranges, exclusions or owned networks with plain SQL: nobody would
tell the eyes. Running the api without the curve key, once eyes have enrolled.
