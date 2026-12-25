# Whose a MAC address is that a switch lists as its own

**Context.** A device that's read by SNMP lists the MAC addresses of its interfaces. Hosts that are known by one of
those are that device, and it would be there twice otherwise. But it's only the device that says so. One that somebody
has broken into can list every host's address, and then the hosts would be gone from the inventory. So it takes more
than its word.

**Decision.** One table decides, for a MAC address that a device may get, for one that it may keep, and for one that it
has to give back. The first row that fits counts:

| | What's known of the MAC address | Whose it is |
|---|---|---|
| 1 | A user has decided | As they decided |
| 2 | An eye has seen it at the address where the device is polled | The device's |
| 3 | It has a name that isn't the device's | Somebody else's |
| 4 | It's kin to what answers where the device is polled | The device's |
| 5 | An eye has seen it at addresses, but never at one that the device lists | Somebody else's. Not known if the device lists no address of that kind besides the one where it's polled |
| 6 | The device has stopped listing it, and an eye has seen it at an address since | Somebody else's |
| 7 | No eye has ever seen what answers. The device is new here, or the MAC address is. And no eye has seen the MAC address at any address, or one has at an address that the device lists for just that interface, and it has no name that only the device itself says is its own | The device's |
| 8 | No eye has ever seen what answers | Not known |
| 9 | Only the device itself says that the MAC address's name is its own, or it's plugged in elsewhere | Not known |
| 10 | The device is new here, or the MAC address is | The device's |
| 11 | Anything else | Not known |

- **"Not known" changes nothing.** Whoever has the MAC address keeps it.
- **Only what an eye itself has seen counts as seen:** a packet with the MAC address and an address that a host can
  have. What a switch says doesn't count, nor does a name, a probe from 0.0.0.0 or a link-local address. It's kept in
  `interface_sightings`, for 30 days after the last time.
- **Rows 3, 5 and 6 wait for two complete readings** that began after what they're about. Until then, it's not known. An
  address that somebody has just set up isn't in the device's list yet. For row 6, that's the first time that an eye has
  seen the MAC address after the device had stopped listing it. An interface that's missing from a single reading stays.
- **An address that the device doesn't list any more** still counts as one that it lists, for a MAC address that an eye
  had seen there before. Whoever is seen there only later has it from somebody else.
- **Where something is plugged in never takes a MAC address away.** A firewall can have each of its interfaces on
  another port of a switch.
- **A device never loses its last MAC address,** and one that a user has merged something into keeps all of them.
- **Names:** the one from the settings is the device's, and so are those that an eye has heard from what answers. What
  the device calls itself (sysName) is only its word. That speaks neither for it nor against it. Only if no eye has seen
  what answers, nor the MAC address at any address, is it all there is, and counts. Names from reverse DNS, and those
  that users gave, don't count.
- **Kin** are MAC addresses of one maker that are at most 64 apart, and those that only differ in the first octet if one
  of them is locally administered. The blocks of hypervisors are left out: there, neighbors are other machines.
- **New** is a device for 24 hours after its first reading, and a MAC address that nobody had seen until two hours before
  the reading.
- **A host with several MAC addresses** is only the device if all of them are.
- **It's only judged when a device is read**, and not with everything that's seen. Hours don't matter there.

**What honest networks pay.**

- A firewall with network cards of several makers that's added after its switches is there several times: once as the
  device, and once for each interface that's on a port of its own. The same goes for an interface that nobody has seen
  until a day later, if it isn't kin.
- An interface that isn't kin and goes by a name that's neither in the settings nor heard from what answers is a device
  of its own.
- **A gateway can be there twice at first:** if no eye sees it where it's polled, and an eye has known it as a host by its
  sysName, while the settings call it something else. People see the polled device with its interfaces, and beside it the
  host with its address, its name and its history. Nothing is lost, and merging the two by hand settles it for good. If
  the two are kin, it also ends by itself once an eye sees what answers. Merging them without being asked would let a
  switch that copies a name have a host that's there already.
- If a device lists some of its addresses but not all, an interface that isn't kin and that's only ever seen at one of
  the others is a device of its own.

If nobody can tell, and an eye has seen the MAC address at an address that the device lists, `infrastructure_claims` has
that address (`listed_ip`). It's there so that people can be asked whether the two are one. What they say stays.

**What somebody gains who has broken into a switch.** Whoever adds a switch trusts it this far:

- On its first day, it can take in hosts that go by no name of their own, if it lists their addresses too and no other
  switch has them on a port. If no eye sees the switch itself, it doesn't matter that another switch has them on a port
  (row 7 comes before row 9), and those that no eye has seen at an address are enough without one.
- Later, that only goes for MAC addresses that nobody had seen two hours before.
- It keeps those until they show a name or an address that the switch doesn't list. So a host without a name stays with
  it for as long as the switch lists its address too, or if the switch lists none but its own.
- **By copying a name, it can keep a host that no eye had seen before,** or not heard by a name. It has to know what the
  host is called, and call itself that (sysName). It can have only one name at a time, so that's one host for each switch, or all that share the
  name. It loses the host if that's only seen at addresses that the switch doesn't list, though it lists others of that
  kind.
  - Closing this would cost honest networks more. A switch that gets an address by DHCP under its own sysName, on an
    interface that isn't kin, looks just the same to an eye. If the settings call it something else, which is common, it
    would lose that interface to a new device.
  - A person can split the MAC address off by hand. It stays apart then: no reading brings it back.
- **By going by a name itself, it can take a host that's there already under that name.** An eye has to hear the name from
  what answers for the switch, by DHCP, mDNS or NetBIOS, so that's up to three names at a time. The switch has to list
  the host's address too, no other switch may have the host on a port, and it only works on the switch's first day, or for
  a host that nobody had seen two hours before. An honest gateway that goes by one name on all of its interfaces looks just
  like that.
- **It keeps a nameless host after it has stopped listing the host's address,** if an eye had seen the host there before.
  That's the price of keeping an honest device together whose list has changed.
- Otherwise, it never gets a host that an eye has already seen at an address and heard by a name of its own, not even by
  calling itself that. Nor one that was there before with an address that the switch doesn't list, though it lists others of that kind.
  Only a host whose MAC address is kin to what answers for the switch isn't safe from that.

**When a host comes back** because a reading says so, what's open goes with it, but not its closed history: that stays with
the switch. It's only divided if a person takes the two apart.

People are told about each MAC address that it lists and that's another device's (`switch.claims_host`).

**Rules out.**

- Going by where something is plugged in to give a MAC address back. That brought back a few more hosts, and took honest
  devices apart: those polled at a loopback, firewalls, and everything with a cable back into itself.
- One rule for getting a MAC address and another one for keeping it. The two disagreed, and devices came and went.
