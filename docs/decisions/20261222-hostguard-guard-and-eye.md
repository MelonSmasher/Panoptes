# What the host firewall guard promises the eye and the worker

**Context.** The eye may only collect while the guard is in place, and the worker's network
has to be one the guard recognizes. Both run in containers that other areas define.

**Decision.**

- **Status.** After every check, the guard replaces `status.json` in
  `/var/lib/panoptes-hostguard`. `status.Read` in `internal/hostguard/status` is the only
  reader anyone needs: it returns an error unless the guard is in place now. Call it before
  every collection run. A check counts for 30 seconds, and the guard checks every 10.
- **Age goes by uptime,** with the kernel's boot ID, so a clock change or a reboot can't make
  an old status look new. Containers share both with the host.
- **The status lists the guarded VLAN interfaces.** An eye shouldn't collect on an interface
  that isn't in the list and isn't the host's management interface.
- **Interfaces go by name.** The worker's Docker network needs a fixed bridge name, with
  `com.docker.network.bridge.name`. The examples use `panoptes-worker`. A worker on any other
  bridge isn't restricted. `panoptes-hostguard status` says if the one from the configuration isn't
  there.
- **The kernel's table of neighbors gets more room.** All interfaces share it, and with the usual
  1,024, one device on a VLAN could fill it with made-up addresses. Then the host doesn't find
  anybody on its management network either. hostguard raises `gc_thresh2` and `gc_thresh3` to 32,768
  and 65,536, unless they're higher. That holds for the whole host and everybody's containers, so it
  remembers in `limits-before.json` what they were, `status` shows both, and they go back when the service
  is stopped or uninstalled. A value that somebody has changed since is theirs, and stays. A restart
  leaves them raised, or there'd be a gap. `raise_neighbor_limits = false` leaves them alone. If they're too
  low, for whatever reason, `status` says so, and the eye still collects: the rules don't depend on them.
- **The worker dials addresses, not container names.** NATS and the agent endpoint are allowed
  by the address and port that the worker connects to, before Docker redirects them.
- **A VLAN interface in a bridge or a bond fails the status.** Its traffic arrives on the
  bridge, where no rule expects it.

**What it rules out.**

- Mounting the status file instead of its directory, or a directory that systemd makes anew
  at every start.
- Other containers on the worker's network: they'd get the worker's access.
