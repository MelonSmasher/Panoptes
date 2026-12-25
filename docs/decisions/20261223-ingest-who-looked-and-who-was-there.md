# What stays of who looked where, and of who was at an address

**Context.** People want to know which addresses nobody uses. That can only be said of an address if somebody looked
there for weeks. But runs and the listings of routers are deleted after two weeks, devices expire, and what's known of
a range says nothing about how large it was last month. None of it can be made up later.

**Decision.** Ingest writes this down by the day, for 400 days:

- **`range_days`: a row for each day on which an eye covered all of a network by some method.** It goes by the network
  and not by the range, so a range that's made larger starts without any days. What a run left out is there too, so an
  exclusion that's lifted doesn't count as looked at.
  - **Hours are bits, and not a count.** The longest gap can be told from them, and a run that's delivered twice, late or
    out of order changes nothing.
  - **It says which network it was:** the site and interface, the MAC addresses of the eye's gateways, and a sample of
    those that answered, which are the 16 smallest of their hashes. An eye can be moved to another network with the same
    addresses. Then hardly anything in the sample stays, while a new router changes nothing in it.
  - It also says in which hours something answered for others, and in which nobody but the gateway did.
- **`router_days`: the hours in which each router's cache was read.**
- **`eye_answers` and `router_answers`: who answered which eye by which method, and whom each router knew.** They have a
  bit for each address, in blocks of 256. A router that knows somebody who never answers an eye is how one notices that the
  eye is kept from others. What was only heard is apart, and so is what somebody entered into a router by hand.
  **`named` has the hours whose answers are all in there.** The days from before the update have none.
- **`address_askers`: who still asks for an address.** Others go on asking for a server that was switched off before
  anybody looked. Up to 5 for each address. Whoever has 21 addresses goes through all of them, which says nothing.
- **`dhcp_gateways`: the routers that DHCP names,** since all of them have to be read before a router's silence counts.

**`address_signs` stays for as long as a range has the address:** the last day with a sign of anybody at an IPv4 address, in
one of the ranges. It's noted before anything is ignored: also what answers in place of others, what isn't good enough to say
who it is, what DHCP gave out, and what somebody entered into a router by hand, with its MAC address. Those are kept apart.

**None of this decides anything yet,** and it isn't shown. Whoever reads it has to know that silence is no proof: what's
switched off, or kept from the eye, can't be seen.

**After an update** it begins with what's still known: two weeks of ARP sweeps, and up to that of the rest. Runs never said who
answered, so of that there's only when each eye noticed an address first and last.

**Cost,** measured for 400 days: 100 ranges, each with an eye and a router, take 51 MB. A /16 in which every block has somebody
takes about 20 MB for each method. Each row is written when it has something new, which is a few times a day.
