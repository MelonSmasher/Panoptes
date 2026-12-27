# Which network a VLAN is

**Context.** People know a VLAN by its name and its network. The list of VLANs had only names, and a switch's page only its ports. EXOS
can also end its list of addresses after the first one, while the names of its interfaces go on saying all of them:
`xlink rtif(198.51.100.18/29)`.

**Decision.**

- **A switch's own list of addresses goes first,** for every maker. Only if an EXOS switch's list has fewer IPv4 addresses than the names
  of its interfaces do the names add the rest. Only the exact form at the end of a name counts, with an address that a host can have.
- **Nothing more is asked of a switch.** The names are stored already.
- **Such an address is kept in a table of its own** (`infrastructure_named_addresses`), because nobody has seen the switch there. Many go
  by the addresses that a switch lists: what's left alone, what a person has allowed there, where workers go, what's deleted. A mark on those
  rows would have to be asked for by each of them, and by everybody who comes later. This way, whoever doesn't ask for them doesn't get them.
- **They're only read where they can't take anything from anybody:** to show a VLAN's network and to offer it, to say that an address isn't
  free, and to understand what an eye has seen. If that's the switch's own MAC at such an address, it's the switch's like any other.
- **Not with virtual routers that somebody has told apart,** and not if two interfaces say the same address: a name doesn't say which
  virtual router it's in.
- **The VLAN of an address is the VLAN of its interface:** by the name in front of `rtif`, as the same switch calls its VLANs, or else by
  the number at the end of the interface's name.
- **A network belongs to a name, and not to a number.** Switches that aren't connected use one number for different networks.
- **Whoever types such an address gets to the switch,** if nobody has the address now and only one switch names it. The page says that the
  switch has it on an interface, and not since when: nobody has seen it there. A longer search, a saved one or a rule doesn't find the switch by
  it. Those go by who was seen where.
