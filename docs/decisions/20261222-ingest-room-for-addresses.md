# How many new addresses there's room for

**Context.** Anyone on a network can claim any number of addresses, and each one that's stored takes a few
KB. So each interface has a limit. It was 800 new addresses an hour after the first few thousand, however
many devices there are. But phones make up new IPv6 addresses each time they connect: with 5 times a day and
2 addresses, 1,900 phones use that up for good. In a test, 3,500 hosts came back from a power cut with 4 new
addresses each. 8,291 of 14,000 weren't stored, and people were told of too many new devices, though there
was none.

**Decision.**

- **Devices that are at home make more room:** 8 more new addresses each, and 12 a day. A device is at home
  on an interface if it's been known for a day, and has answered there in the last 7 days, at an IPv4 address
  in one of the interface's ranges. At most 4,096 count on an interface, and 8,192 for an eye.
- **They don't count for more than the ranges have addresses.** So whoever makes devices up can't get more
  than what an administrator expects there anyway, however patient they are. In a /24, that's 3,000 more
  addresses a day, on top of 19,200.
- **One device gets 64 new addresses in 24 hours.** Before, one that claimed thousands left no room for all
  others. A server with more than that gets there in a few days.
- **That goes for IPv6 ranges too.** Addresses in a range had no limit, which is right for IPv4, where the
  range is one. But an IPv6 range has more addresses than anybody could store.
- **People are told in other words** if there's no room for new addresses of known devices. It isn't
  urgent, and it says which device has most of them. Only new devices still are.
- **What there was no room for isn't lost for good.** The address is stored when it's seen again and there's
  room.

**What it doesn't cover.** Networks without an IPv4 range, and eyes that only listen, have no devices that are
at home, so they get what every interface gets.

**Behind a router, since 2026-12-23.** A router's ARP and neighbor cache could bring any number of new devices and
addresses, because anybody behind it can make them up. Now the same limits go for each router:

- It shares one budget with what the same device says as a switch. On top, there's room for one new device for each
  address in the IPv4 ranges behind it.
- At home are the devices in its cache at an IPv4 address in one of those ranges, if they've been known for a day.
- The first reading of a cache has no limit. It brings all who are there, and nothing of it is news.
- What there's no room for is left out of the reading, as if the router hadn't listed it. If the address answers a
  sweep, it's there as a device without a MAC address until there's room.
