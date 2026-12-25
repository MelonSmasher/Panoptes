# What goes through routers shares one limit

**Context.** A router keeps an entry for each connection that goes through it, often for two minutes, and a small one has
room for a few thousand. When the table is full, nobody behind it gets anywhere. Each scan had a pace of its own, 50 a
second, and a worker does four at a time.

**Decision.**

- **All workers of an address space together start 30 connections a second through routers** (`ENRICH_ROUTED_RATE` of the
  role enrollment). With two minutes for each entry, that's about 3,600 in a table. The server divides it among the
  workers that have reported in the last two minutes, and each hears its share with what it must leave alone.
- **A worker that has just joined waits for its share,** at one connection a minute, until all others say that they go by
  no more than their smaller share. Each sends back what arrived in the last answer, so a lost answer doesn't end the
  handover. Because they ask every 20 seconds, that takes up to 40 seconds—and two minutes at most, since a worker that
  hasn't had an answer for 75 seconds connects to nothing, and one that's gone stops counting after two minutes. So together
  they stay within the limit.
- **A worker takes for granted that there's a router,** unless the address is in a network of one of its own interfaces
  (tunnels don't count), or the host has taken a connection whose packets no router passes on. For that, up to four
  of the job's ports get one with a hop limit of 1, or 2 from a container (`WORKER_NEAR_HOPS`), and later up to two that
  turn out to be open. It's good for an hour.
- **A refusal proves nothing.** Some firewalls refuse in the host's name before they look at how far a packet may go. So a
  host that only refuses counts as behind a router. That makes its scan slower, and does no harm.
- **Ports 25, 53, 80, 443, 853, 3128 and 8080 aren't used for that,** because routers and proxies often answer those in
  the place of others.
- **These connections don't wait for the routers' limit,** since they don't get that far. If they did, a busy limit would
  make every host look far away, and keep itself busy.
- **Jobs get the time that this takes,** if half of the limit is left for each.

**What it rules out.** About 2,000 daily scans a day fit through routers at this pace, and more workers don't help. Workers
from before this don't know the limit. A host counts as near by mistake if a firewall takes connections in its name, and if
something opens the container's connections anew, as rootless Docker, Podman and Docker Desktop do: then the hop limit is
lost, and `WORKER_NEAR_HOPS` says nothing. The same goes for a worker without a network of its own if that's set to 2.
