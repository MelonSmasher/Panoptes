# The inventory's tables

**Context.** Ingest writes devices, and the indexer, the api and the notifier read them. The
package comment of `internal/ingest/inventory` says how to read each table.

**Decision.**

- **`devices` rows are never deleted.** Merged and retired ones change their status, and
  `device_aliases` leads from a merged device to the one it's in, always in one step.
- **`bindings` holds the open ones and the ones that still matter.** Older closed bindings
  move to `binding_history`. One partial unique index makes "who has this address" a single
  indexed read.
- **Everything the search index shows goes with `version`.** Whoever changes such a field,
  users' tags and notes included, adds one to it and writes an index trigger, in one
  transaction that updates the `devices` row first.
- **The events log is `events`,** written in the transaction that makes the change. It holds
  the protobuf exactly as it's published, so the timeline doesn't depend on the outbox.
- **History is partitioned by time**, and the application can't create or drop tables. The
  function `maintain_partitions(table, step, keep)` does that for it, with the owner's
  rights. Any table with one timestamp as its partition key and a default partition can use it.
- **What only the identity rules read is in `jsonb` columns.** Its layout can change without
  notice.

**What it rules out.** Deleting a device outright, changing history, and updating a device's
visible fields without its version.
