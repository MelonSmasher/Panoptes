# hostguard changes its own configuration

- **Status:** accepted
- **Date:** 2026-12-26
- **Workstream:** `ws/web-shell/the-first-hour`

## Context

The pages told people to add a line to `/etc/panoptes/hostguard.toml`, and to restart the guard. A line that `check` refused stayed in the file. The guard
starts before the network, so it can't look then whether its rules would close the host to whoever manages it. The next start did just that.

## Decision

- `panoptes-hostguard allow` adds an interface or a network. It finds out by itself which list or route that is. It edits a copy, reads the copy back to
  see that nothing else has changed, and checks it. Only then does it replace the file, keep the old one as `.bak`, and restart the guard. If the guard
  doesn't start, everything goes back.
- The guard only goes by a configuration that `check` or `allow` has passed on this host. Their SHA-256 are in `configurations-passed`, next to the status.
  Otherwise, it goes by `last-good.toml`, the last one that was in place, and the eye's page says why. The very first one needs no check.
- The first network for a worker writes the section `[worker]`. That section closes everything it doesn't name. So it also names the management networks, and
  private networks behind them, which the worker got into before. `--only` leaves those out.

## What it leaves out

The guard doesn't open a VLAN interface that has a default route. A device on that VLAN could bring one about, over DHCP for example, and open the host
to itself. `check` refuses such a configuration while somebody is there to read why.
