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
| 12 | What had it has turned out to be the device, nobody has taken that back (see below), and it hasn't been seen since the device stopped listing it. If it has, row 6 counts for it, whatever addresses the device lists. If a worker has looked at both since, and they were two after all, it's somebody else's | The device's |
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
- **A device never loses its last MAC address** by a reading, and one that a user has merged something into keeps all of them.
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

**A host that turns out to be the device** becomes a part of it, whatever row says that it's not known or somebody else's. That
takes both sides, because the device's word isn't enough: a wireless controller can list the MAC addresses of its access points,
and a computer those of its virtual machines. All of these have to be so:

- All of the host's MAC addresses are on the device's interfaces, and nothing contradicts that it's one piece of hardware.
- What answers where an eye has seen it has an SNMP engine with that MAC address in its ID.
- Another polled device hears that MAC address over LLDP, CDP or EDP under the device's own system name, or the device signs
  with that same engine.
- Nothing speaks against it: a user's word, a name of its own, another serial number, another site, another engine or start than
  the device's at the same time, or than another such host's, or another MAC address under the device's name that it doesn't list. That such a neighbor was taken
  for the device by its name proves nothing: two new switches of one model have the same one. Its address does.

**An address without a MAC address** is the device's if two looks of workers, one there and one at an address of the device's own, show the
following. Its own is where it's polled, and where an eye has seen one of its MAC addresses. That it lists an address isn't enough: another
router can share it, and answer there.

- the same SNMP engine, with a MAC address of the device in its ID,
- that it has started equally often and at the same moment, and
- the same SSH host key.

The engine and the key aren't enough, not even both. Machines that were made from one image have both, and so does a switch that got
the configuration of another one. They haven't started at the same moment for the same time. An engine that doesn't say when it has started
decides nothing.

What a worker has found counts by the fields that it fills in itself. Whoever answers writes the text of the answer, such as the banner of an
SSH server, so nothing that's read out of that counts.

**The address where an eye has seen such a host** is the device's own from then on, although the device doesn't list it, for as long as
it lists the MAC address, an eye has seen it there in the last 30 days, and nobody has taken that back. The same goes for the host's other
addresses where it gives the same signs. At any other address that it doesn't list, a MAC address of a polled device still says nothing:
it can answer for others.

**An address without a MAC address leaves the device again** once two looks prove that something else is there: another engine, or another
start, while one of the two was running the whole time between the looks. Routers can share an address that moves. Another SSH host key proves it
too, if the device still had its own after that, where it's polled. If nothing answers there, or the device has started again in between, that
proves nothing, and nothing changes. It also leaves once the MAC address in the engine's ID isn't the device's any more.

All of that is kept like a merge that a user has decided, with what it went by, and a user can undo it. Then it isn't done again. Merges have to be
undone in their order, so what was found out later about the same device is taken back along with it. That's not remembered as wrong, and the next
reading does it again if it's still so. What a user has merged later is in the way, and has to be undone first. They can also split off just that part, which counts the same.

If a device has been silent at such an address for long, whoever answers next is a device of its own until a worker has looked at it. Nobody is told
that there's something new until then. If it's somebody else, they are. If it's another polled device, such as the other one of two routers that share
the address, they aren't.

If nobody can tell, and an eye has seen the MAC address at an address that the device lists, `infrastructure_claims` has
that address (`listed_ip`). It's there so that people can be asked whether the two are one. What they say stays.

**What a relay gains.** A machine that passes on SNMP and SSH to the device looks just like it, if no eye sees a MAC address there. It's taken for an
address of the device. Its other services are then shown as the device's.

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
- **By copying the name of gear that isn't polled,** and listing its MAC address, it can take that one device in, if it announces
  that name itself and has an SNMP engine with its MAC address in the ID.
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

**The addresses that only the names of an EXOS switch's interfaces say** (see 20261226-snmp-decoders-a-vlans-network.md) make a device at such an
address a part of the switch, too. It has to be nothing but that address, or only known by MAC addresses of the switch's own interfaces. All of
these have to be so:

- In two readings in a row, the interface is up and has the address in its name, and no other device that's polled lists it, names it or is
  polled there. A router that has an address on an interface that's up answers for it itself, whoever is asked by way of it.
- For 30 days, no eye and no router has seen another MAC address there. The device has no name of its own and is at the same site, and no user has
  said that the two aren't one.
- What a worker has found there isn't another machine's: not another SSH host key on the same port, and not another SNMP engine. If something
  else had turned out to be there before, it takes the switch's host key.

Most of these have nothing that could be compared, so it rests on the switch's word and on nobody contradicting it. A second machine with the
same address, in a part of the network that isn't reached by way of the switch, would be taken for the switch until it shows a MAC address, a host
key or an engine. It's undone like any other of these. A name that's missing later, or an interface that's down, undoes nothing.
