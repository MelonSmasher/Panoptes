# What's known of every address of a range

**Context.** Somebody who needs an address wants to know which ones nobody uses. Nobody can see that: what's switched off
doesn't answer. A list that calls such an address free is how two devices end up with the same one.

**Decision.** There's a page and a CSV file for each IPv4 range, up to a /16, that say what was seen, and never that an
address is free. Each address has the first of these that fits:

1. **In use:** a device has it, or had it in the last 30 days. Or it's an eye's, a router's or a virtual gateway's own, or
   somebody answered whom nobody knows.
2. **Had by somebody:** the last device that had it, however long ago that was.
3. **Reserved,** or in the part that DHCP gives out, if somebody has said so.
4. **Can't tell,** with what speaks for somebody there: a router still lists it, somebody has entered it in one by hand, DHCP
   gave it out, others still ask for it, or something answers there that answers for others too. Or nobody looks: it's
   excluded, or no eye has gone through it since yesterday.
5. **No answer** since some day, with how many of the days since then an eye went through it, and the longest gap.

- **What says most about somebody who may be there comes first.** An address that's excluded and that a router lists is one
  that a router lists.
- **Whoever asks for 21 addresses or more** goes through all of them, so it says nothing about any.
- **Everybody who's signed in sees it,** as with devices. The file is in the log of changes, like other downloads.
- **Days are in UTC,** as in the daily record. An address counts as looked at on a day if an eye went through all of the range
  at least once and didn't leave it out.
- **The key on the home page says "Nobody seen"** where it said "Free".

**What people can say about addresses.** It takes an editor, and the log of changes has it.

- **Reserve up to 256 in a row, and for what.** The addresses are looked at once more: one that's in use can't be reserved,
  and whoever comes second hears who was first. One that somebody had can be, and the page goes on saying who that was. No
  DHCP server hears of it.
- **Which part DHCP gives out,** or that there's no DHCP. It goes by the network, so a range that's made larger has no answer
  yet. What was heard is only a hint, since nobody hears all of it.
- **That whoever had an address is gone for good.** Then the days from that day on count, until a device is seen there again.
- **What DNS calls an address,** asked when somebody is about to reserve that one. Only the DNS server is asked that Panoptes'
  own server is set up with, for two seconds at the most, and never the device. A name is a warning. No name says little:
  that server may not know the network. Without one, the page leaves it out.

What's reserved, and what DHCP gives out, comes after "in use" and "had by somebody", and before "can't tell".

**What it doesn't do yet:** say that an address "looks free". That's stricter, and follows by itself.
