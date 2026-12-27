# What an eye does by itself

**Context.** An eye works for days without the central services, on a host whose guard can fail
at any time. The central services have to know what its silence means.

**Decision.**

- **Everything an eye collects goes through an outbox on disk,** `outbox.db` in its state
  directory, in the format of bbolt. It holds 512 MB and a week by default. `Nats-Msg-Id` is the
  envelope's ID, and it stays the same however often a message is sent.
- **The outbox is written every five seconds at most,** because each write waits for the disk, and an SD card wears out. After a
  quiet moment, it's written at once. What was delivered is deleted with the next write. So if the power fails, the last seconds are
  lost, and a gap marker says so. What was delivered in the last minute is sent again.
- **Everything is written in the order in which it was collected,** also what's large. So once something has arrived, whatever was lost
  before it is in a marker that has arrived too.
- **When the outbox drops data, it writes a gap marker in the same transaction,** in the place
  of what it dropped. Markers for the same reason are merged, under a new ID. Nothing is sent
  after a marker until the bus has it.
- **The producer is filled in when a message is sent,** because an admin can move an eye to
  another site, and then it may only publish from there.
- **An eye collects on an interface only while hostguard's status is good and names it,** as a
  VLAN interface or a management interface. Routed ranges have to leave through such an
  interface too. The one exception is LLDP and CDP; see the record about ports.
- **A bad range or interface is left out, and the heartbeat says why.** A bad exclusion stops
  everything, because nobody knows what it was meant to protect.
- **A new config only restarts what it changes.** A run goes on if its range, its limits and the
  exclusions inside its range are the same, and its snapshot still names the version that it
  started under. An exclusion that's added stops every run that it touches before the new config
  is in force.
- **A revoked eye remembers that,** in the file `revoked`, and collects nothing until it's
  enrolled again. The process goes on running, so Docker doesn't restart it in a loop.
- **Heartbeats and commands** are in `proto/panoptes/eye`. `internal/eye/bus` is for whoever
  reads or sends them. An eye answers a command before the work is done.

**What it rules out.**

- Two eyes with one state directory, or enrolling while the eye runs.
- Going back to an older eye whose outbox has another format: it takes the file for damaged,
  moves it away and reports a gap.
