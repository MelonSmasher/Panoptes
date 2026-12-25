# Ports that something else answers in place of the device

**Context.** Many routers redirect all DNS to themselves. Then port 53 answers at every address behind them, and each device
seemed to have a DNS server. Web and mail proxies, captive portals and firewalls that take every connection do the same.
A host that slept seemed to answer too, so its real ports were reported as gone, and as new when it woke up.

**Decision.**

- **A scan asks addresses that nobody has,** in the same network, for what it found open on the device. If both of them
  answer the same, the port isn't the device's. The network's own address is enough by itself for that.
- **The same network** is the smallest one that a range or a polled device names, and the /24 if there's none. Two networks in
  one /24 are common, and a router can redirect one of them only.
- **Silence alone proves nothing.** The port is the device's own if both addresses don't have it open, twice, and the device still
  answers when it's asked again in between. A router that lets through a few questions each second is silent now and then.
- **If something else answers a port over UDP, silence over TCP doesn't settle it,** and the other way around. The port counts
  then, but it isn't confirmed. Leaving it out would hide a real one: some routers redirect DNS over UDP only.
- **The worker compares,** before it sends anything. Results come in parts and in any order, so the server couldn't take
  back in time what one part has already changed.
- **"Every connection is taken" isn't about every port.** The worker names the open ports that it leaves out, because they said
  something or a person has vouched for them. It does so in each part of a result, since the services can be in another one.
- **If a job runs twice, the later run is right.** That goes by how often the bus had given out the job, and not by times: two
  workers' clocks can differ, and one can be wrong. Older workers don't say it, and then the order of the runs' IDs counts.
- **There are three verdicts:** the same, the device's own, or it can't be told. If it can't be told, the port counts, unless the job
  carries that answer from an earlier scan. Otherwise, one lost packet would bring a false port back, with an alert.
- **What's remembered is as old as its last proof,** and good for 14 days. If using it made it younger, a redirect that has ended
  could hide a port for good.
- **In IPv4, each batch of jobs takes other addresses,** at random. Whoever answers at two of them doesn't have a say in every scan.
  In IPv6, they stay the same, so that the router doesn't have to look for new ones each time.
- **Such a port counts as not tried.** It's not open, closed or silent, and no sign that the host is awake.
- **Only the device's own scan takes its port away,** without any news. The row goes into the history as `stand_in`, which the
  timeline leaves out. It stays if two scans found that the port is the device's own, if another worker that's still there saw it last, or
  if something else used to be there. Its page then says that it can't be checked.
- **Who really answers keeps the port:** routers, the DNS servers that DHCP or a router names, and whatever people have said.
  A polled device isn't a router just because it's polled.
- **The words never go further than the proof:** something in between may be answering.

**A simpler way,** and why it isn't done: one test for each network and round, only for ports that are open on
several devices. That gives the first devices a false port, and an alert each, whenever a redirect starts.

**The weaker proof removes nothing.** If the same answer comes from everywhere, and there's no address to compare with, it can
just as well be ten equal access points.

**Measured** in network namespaces, with a router that limits questions, 12 hosts at a time, and unused addresses that vary:

| 12 hosts without DNS, and the router redirects it | Rounds | False ports confirmed as the device's own |
|---|---|---|
| Silence once, as it was at first | 27 | 8 |
| Silence twice, before and after the second answer | 36 | 1 |

Limits: 20 or 2 new connections a second, or 2 DNS questions a second. Confirmed once isn't for good: that takes two scans, with
no proof of the contrary in between. Three scans would make that rarer still, but every real port, on every network, would be
without protection for a day longer. One case in 36 rounds, at the strictest limit, isn't worth that.

| 12 hosts with a DNS server of their own, 2 rounds for each limit | Taken for the router's |
|---|---|
| It answers something else than the router | never |
| It gives the router's very answer, and only UDP is redirected | TCP: 0 of 6 at 20 connections a second, 7 of 23 at 2 DNS questions |
| The same, and the redirect ended less than 14 days ago | TCP: 7 of 35, UDP: 8 of 47 |
| The same, and DNS is redirected for all the other addresses | nearly always: that can't be told from outside |

In the second and third row, the answer is only remembered. That never takes away a port that's listed, but a new one stays out
until a scan can tell, for 14 days at most. Its page says so all that time: whether the device has it can't be told. A server like that is safe once DHCP names it, or a person vouches for it.

**What this doesn't settle.**

- A DNS server behind such a router can't be told apart from outside. A person has to say it, unless DHCP names it.
- A redirected port that isn't one of the usual ones shows until three devices have it.
- A firewall that takes every connection hides real ports that say nothing by themselves.
- Such a firewall can also refuse for every address. "Closed" isn't the host's word then.
- A scan stops at 256 open ports. Behind a firewall that takes every connection, it may never get to a port that's known, and
  then a port without words goes, unless two scans have found that it's the device's own. Sparing all ports that weren't
  tried would keep the false ones for longer.
- Somebody on the network who answers only the worker, at every address that nobody has, can hide a port that gives the
  same answer. By taking every connection there, they hide new ports without words. The pages say what isn't counted, but
  there's no alert. In IPv6, two addresses are enough for that.
- Ports without words that one worker has seen, and that are open for every address from another one's place, stay as they are.
- Two workers can disagree. Then the port is listed as long as the one that finds it open saw it last.
- A polled network larger than a /24 can start far from the device, and that address isn't checked to be private.
- A router that's only polled over IPv6, and one that shares an address without being polled, isn't known to be one. A
  person has to say that a port is its own.
- A device without an address keeps its false ports until it's back, since nothing can be asked. If it comes back at another
  address, they end as moved, and the timeline shows them.
- Sweeps don't know of this. If a router answers port 80 or 443 for a range smaller than a /28, addresses that nobody has
  can still become devices. An eye can be on another path than the worker, so it needs a proof of its own.

**Rules out.** Taking a port away from a whole network at once: two unknown machines that wake up on the control
addresses could then take it from all of a uniform fleet.
