# Who probably made a device whose address isn't registered

**Context.** Many routers and access points use a block of their maker's with the bit for locally administered
addresses set: 00:00:5e turns into 02:00:5e. The IEEE's registry has nothing to say about those, so a network's gateway
was often listed without a maker. But phones make their addresses up, and some of them look like that by chance.

**Decision.** The maker is given as "probably" if all of this is so:

- **The block without that bit belongs to a company that makes network gear.** `internal/classify/makers.yaml` has the
  list, with the words that only its devices use of themselves, and its numbers in SNMP object IDs.
- **Something else fits.** The device names that company or its products over UPnP, LLDP or CDP, SNMP, or on a web page
  or its certificate. Or another of its addresses is registered to the company. Or it's a gateway: it says so over UPnP,
  an eye's host has it for its default gateway, or it's polled and knows the neighbors on several networks.
- **Nothing speaks for a phone or a tablet.** Some companies in the list make those as well. For them, the device has to
  be known as network gear by other rules. For a gateway that only says that it's one, nothing may speak for a
  computer either.

**How often chance alone would do it.** Of all addresses that a phone can make up, 1 in 541 is in such a block without
the bit (0.18 %). So with 1,000 phones, about two would get a maker if the address were enough. A test works that out from the
registry, and compares it with random addresses. Another one gives a million random addresses to each of twelve kinds
of phones and laptops, among them one that shares its connection and says it's a gateway: none gets a maker.

**An eye's word about its gateway is a sign, and never an identity.** Eyes name the default gateway of their host's own
network, with the MAC address from its ARP cache. Whoever answers for the address is in there, so:

- The first one that's named counts, and anybody else only after a week without a break. Until then, the old one stays.
- The device has to have been seen at that address, in a range that the eye has on that interface.
- It's worth something for the type and the maker. No device is merged or moved by it, and no address changes hands.
- For the type, it only counts if nothing else says what the device is. A firewall that's a gateway stays a firewall.

**It's kept apart from what's certain.** `device_macs.vendor` only ever has what the registry says. The table
`probable_makers` has the rest, with the evidence. A search tells them apart, too.

**What it doesn't cover.**

- A gateway that gives none of these signs stays without a maker. That's one in a network where no eye's host has its
  default route, such as a VLAN that an eye only listens to.
- A router that somebody built, with a made-up address, gets a wrong maker in 1 of 541 cases if it says that it's a
  gateway over UPnP and gives no sign of being a computer.
- Some makers change more than that one bit, for the second and third network of an access point. Those addresses have
  no maker.
- A device can say what it likes. It can choose its own maker that way, as it can its type, and nobody else's.
