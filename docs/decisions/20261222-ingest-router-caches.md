# What routers have in their ARP caches

**Context.** Behind a router, no eye can see a host's MAC address. The router knows it, and
remembers it long after the host has left. The rules for what that proves are in
`internal/identity`. This is about what ingest keeps for them, and about what it adds.

**Decision.**

- **Every complete reading counts, and a failed one counts for nothing.** `router_polls` has when
  each cache was read. `router_listings` has from when to when a cache had the same MAC for an
  address, and a row isn't written again while that goes on.
- **A cache is a router and an SNMP context.** Each VRF is an address space, by
  `infrastructure_vrfs`. What a router says about a VRF that isn't in there is left out.
- **A router serves a routed range if it has an address in it**, by its own address table. If one
  that serves a range has been read in the last day, an answer to an IP sweep waits for the next
  reading of all of them. What none of them lists then becomes a provisional device. So a host
  that's really new while its router can't be read waits for up to a day, and in return, the
  known ones aren't taken for new.
- **`unsettled_addresses` has a row for as long as an address keeps changing hands.** Nothing may
  be scanned by such an address, whoever asks for it.
- **A router is a reporter like an eye**, so a host that only it knows goes quiet when it's read
  and doesn't list the host any more.

**Rules out.** Judging a reading by itself, and taking a router's word for a host being alive.

## What a router remembers is no sign that somebody is there (2026-12-23)

**Context.** On a small network, Linux never drops an entry from its ARP cache. Hosts that had been overheard once and left
before any sweep stayed for good, because each reading of the router counted as a sign of them.

**Decision.** In a network that an eye sweeps by ARP, a router's cache doesn't count for a host that this eye has seen there
itself. The eye's silence counts then, as if there were no router: after an hour or two sweeps, whichever is longer, and only
while the eye was listening.

- **"Seen itself" is an answer to ARP, or ARP that was overheard.** A DHCP message isn't enough: it gets through where a
  network keeps its hosts from answering each other, and there, the router is all there is.
- **"There" is the network that the sweep covers,** also if it was at another address in it, but not more than a month
  ago. Only the silence of an eye that sweeps that very network counts. Another eye may know the host too, from where it
  is itself or because it has overheard it here once, but that it's silent says nothing.
- **If the router notices first that the host is back, that counts as a sign, once.** The time that it may be silent
  starts over then, for its IPv6 addresses too.
- **Whoever announces a service is there.** Some speakers and TVs never answer a sweep, and send mDNS or SSDP every minute.
  That doesn't say at which address, so it keeps the IPv4 address at which the device was seen last.
- **IPv6 addresses follow the IPv4 one.** No sweep asks for them. They end once the device's last IPv4 address in the same
  address space has, if an eye has seen the device itself and hears nothing of it any more. Unless that eye has met
  the IPv6 address itself, the device can be in another network by now. Then every eye that's in some network of that
  address space has to have listened. A device that only has an IPv6 address, in a network that eyes only ask from afar,
  can end by that, because nobody would hear it there.
- **Who holds an address hasn't changed.** A router that still lists somebody from before never gives them the address back.
- **Who had left before the update is no news.** What had been silent for long enough by then, and was only kept by a
  router, ends as a baseline, so nobody is told of each. Whoever leaves later is news, also in the first hours.
  `rules_since` says when the update was.

**What stays as it was.** A host that only routers know, or that was only seen in another network, stays for as long as a
router lists it. So does an IPv6 address of a device that never had an IPv4 address, or only had one in a contest. For
those, it takes what the router itself says of each entry: whether it has reached the host lately.

**What it costs.** A host that never answers ARP and sends nothing that an eye hears for more than an hour is without its
address until it's heard again. The device stays for as long as a switch has it.

**What's still open.** If an eye is replaced, the new one hasn't seen anybody yet. Who had left before that stays for as long
as a router lists them. And if a router learns an entry again within the hour, that looks like the old one, so it doesn't
count as a sign.

## Whom a router reaches

Some routers say of each entry whether the host has just answered them ("reachable"). Only that is a sign of a host that only
routers know. Everything else says nothing, because a quiet host looks the same as one that has left.

- **It's gone** once no router that lists it has reached it for `absence.StillThere`, and nobody else has noticed it either, a
  switch included. Every router that lists it has to have told for all of that time whom it reaches, and has to have reached
  somebody since. `router_states` has since when each has. If a router can't be read for a while, or leaves that out, it starts
  over. When it last reached a host is kept for as long as it lists the host.
- **It's back** as soon as a router reaches it again, though the entry was there all along: the first one to be reached after the
  closing (`router_listings.back_at`), whatever is reached later. Where an eye sweeps, and has seen the host itself in that
  network in the last 30 days, its sweeps decide that.
- **Who holds an address** doesn't depend on it otherwise.
- It counts from the update on (`rules_since`, "reached"). Who has given no sign since then ends, and nobody is told of it, not in a digest
  either (`Event.update`). The history has it.
- It's only for IPv4, because `router_reached` only has that.

A host that never talks to anybody through the router is never reached. Unless a switch has it on a port, it seems gone. RFC 4293
has routers that don't check their neighbors say "unknown", which most do for IPv4. For those, nothing changes.

`waiting_addresses` has the addresses that somebody answers at and that have no device yet, with
the routers that would know whose they are. A page that lists hosts should show those too.
