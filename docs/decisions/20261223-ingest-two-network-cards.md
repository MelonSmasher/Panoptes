# One machine with two network cards in one network

**Context.** A machine that's connected twice to one network, such as by cable and over Wi-Fi, mostly answers ARP with
both cards for each of its addresses. Linux does that unless somebody changes it. For Panoptes, that's two hosts that
use two addresses in turns: two conflicts, each with an alert. Homes and offices have many such machines.

**What can be told apart.** Only what's seen at more than one address says anything:

| | At the first address | At the second one |
|---|---|---|
| One machine with two cards | A and B | A and B |
| Two machines with one address by mistake | A and B | only its own |
| Somebody between two others | A and X | B and X |
| Somebody who makes up answers for both cards | A and B | A and B |

The last one looks just like the first, because the sender of an ARP reply can write anything into it. No other sign
settles it for sure: the ports of a switch, names and open services can all be passed on or copied.

**Decision.**

- **The event says which other addresses the same two share** (`also_ips`), and the alert says what that mostly is, and
  what else it can be. The conflict stays a conflict, with everything that follows from it: whoever has the address keeps
  it, and it isn't scanned.
- **It's no news if it was like that at the first look:** both devices were there when their network was first looked at,
  and it's within an hour of that. That's the same as for devices that were there already. Later, it always is.
- **An address of a router or of a virtual gateway is never treated like this.** Whoever answers there may get to see
  everybody's traffic.
- **People decide if it's one machine.** Once they've merged the two devices, both cards are on one side, and there's no
  conflict any more. `shared_addresses` has the pairs, for a page that suggests it.

**Rules out.** Merging the two by itself, and keeping quiet about it whenever it looks like two cards. Either would let
somebody take over a device's address by answering for one of their own with its MAC address.
