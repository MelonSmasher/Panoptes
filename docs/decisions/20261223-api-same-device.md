# One device or two: only people can tell

**Context.** A laptop's wired and wireless cards are two devices here, with the same name and both there at
once. Nothing that they send proves that they're one: a hostile host can call itself anything, and can have
any MAC address that isn't in use. The rules only merge what they can be sure of.

**Decision.**

- **Nothing is ever merged because of a hint.** `ListLikelySame` says which devices are probably the same at the
  same site, why, and whether both were there at once. A person says yes or no.
- **What makes a hint,** the best reason first. The page says which it is, and what it doesn't prove:
  1. *An eye says that both are its own computer's network cards.* Only the computer itself knows that. But an
     eye can be in the wrong hands, and then it can name any MAC address. So it counts only around the eye: one
     of the two has to be in one of its ranges with that MAC address, both at the range's site and in its address
     space, and neither at an address that only another eye covers. It isn't enough to look at the eye's ranges
     alone, because the other cards are mostly in networks that only a switch or a router tells about. Whoever
     answers for others (proxy ARP) is in any range that it's asked in, so it isn't that one.
  2. *Both answer for the same two addresses or more.* See the record about two network cards. It doesn't count
     if one of the addresses is a router's or an eye's default gateway, or if one of the two is a proxy.
  3. *A switch or a router lists the other one as its own interface,* and an eye has seen that MAC address at an
     address that it lists too, but nobody can tell whose it is. See the record about whose a MAC address is. Mostly
     that's a gateway that's read in a network without an eye, and that an eye has known as a host elsewhere. Only
     the switch says so, and one that somebody has broken into can list any host. So it's asked on the pages of both,
     and the page says whose word it is.
  4. *Both call themselves the same* in DHCP, mDNS or NetBIOS, without the domain. Not by a reverse DNS name,
     which is an address's, and not by one that people gave. Names that more than six devices have, or that every
     device of a kind starts out with, say nothing (package called has the list). Phones and tablets are never the
     same by name: two visitors can have a phone of the same name, and so can one person before and after buying a
     new one. If both made up their MAC addresses, they aren't either, whatever they are. Makers do that so that
     nobody can tell, and we don't work around it. If only one did, both have to be computers: that's a laptop's
     Wi-Fi and its cable.
- **"No" is remembered for the two,** whatever speaks for it later, and also for what either becomes a part of.
  A third one is asked about anew. Two that were split aren't suggested either.
- **What people decide lasts.** The marks on the MAC addresses are the engine's: see "What users decide" in
  package identity. No poll or sighting undoes it.
- **Everything can be undone, the newest first.** A merge that was undone gives the device back under its old
  ID, so its history, events, scans and vulnerabilities are its own again. What people had said about each
  goes back too, and what they've changed since stays.
- **Two that are two again are as if they had never been merged,** as far as anybody can tell. A property of the
  engine compares all of both with a copy that never was.
- **What a merge changed is read back from its record, not worked out.** While the two are one, it makes no difference
  which of them uses an address, so an address of one can go on with the MAC address of the other. Afterwards nothing
  says whose it was. So the merge keeps the addresses of both as they were, with their announced services, their
  scan settings and the days on which they were seen. Who had which address, and when, is the truth, and the rest
  follows from it:
  1. *Which device is a part of which.* The one that comes back has everything that had been merged into it before. A
     device that joined since goes along if it was that one.
  2. *Addresses.* Each goes back to whoever had it. If it has gone on with the other one's MAC address, it's cut in two
     at the merge. The earlier half keeps its ID, because the record of an older merge can name it too. The later one gets
     a new generation, because what's found at an address is looked up by that.
  3. *What was found at an address* goes to whoever had it at that time. If nobody knows who that was, it stays. Of the
     history, only what has ended since the merge is looked at, or in the two weeks before it, because evidence can arrive
     late. What ended earlier has never moved. With two years of history, that's the difference between a moment and ten
     seconds.
  4. *How each one stands* is as it was, unless it was seen or the absence rules decided something since.
- **Nothing that has ended comes back,** neither an address whose history has expired nor an announcement. What the two
  take back while they're one is kept in `ended_announcements`, with the address that it was at. The history doesn't do
  for that: it has a limit for each day, and doesn't have an announcement that the other one's had taken the place of.
  Each hour, the records forget what has expired or ended, so that they don't keep anything for longer than the settings
  say.
- **Whose an announcement was is asked in one place** (`inventory.Announcer`): who had the address when it was last heard,
  by the records of the merges since then. Three things go by that. A goodbye only ends what the MAC address had announced
  that says it. That goes for every device with several of them: if it comes from another one, the announcement stays until
  it runs out. An ending is only noted for whoever it was. And an undo only leaves out what that one has ended. If nobody
  knows whose it was, the announcement stays. A property with random stories compares all of this with what each host
  announces itself. It has two exceptions, because of two that are one there's only one announcement of the same thing:
  - What one began to announce while they were one is missing, if the other one's then took the place of it. It's there
    again once it's announced again.
  - If nobody answers any more at an address that one only got since the merge, and the other one's announcement had taken
    the place of that, the older one from the record comes back until it runs out.
- **Each goodbye reads the records of all merges that aren't undone.** That's nothing with dozens of them. From some
  hundred on it's worth measuring.
- **Nothing is scanned that somebody has said to leave alone,** before the merge or since. Whoever turns scanning off for
  a device turns it off for each of its parts.
- **Not while Panoptes reads the device at an address where the other one answers.** What answers there is what's being
  read. So that has to be stopped first. One that was taken out of a switch or a router stays decided for good, or the
  next reading could merge it again, by a rule, and nobody could undo that.
- **A split that takes off just what a merge brought is undoing that merge.** Taking the split back merges them again,
  unless one of them has been merged with a third one or split since. Then that comes first.
- **What nobody can tell is said:** at which addresses both were while they were one. The page says so before a split and
  after undoing, and for that time, nobody who asks who had the address hears that it's certain.
- **Undoing locks the addresses first and then the devices,** as evidence does, or the two would wait for each other.
- **Splitting off takes somebody who has seen it,** and in one address space only what was seen there. Otherwise
  it would be a device that nobody has seen, and that nobody could ever miss.
- **Nobody is gone because of a decision.** That's for the absence rules: only they know who has been listening.
  A device that they had found gone before a merge is gone again after it, unless it was seen since. Any other
  stays active until they look the next time.
- **A preview does the same as the call, and takes it back.** So it can't say anything else than what would
  happen. It holds the devices' rows for that long.
- **Who may:** members and administrators. Viewers see the hints and the decisions. Each decision is in the
  log of changes, with the MAC addresses, because the two mostly have the same name.
- **Two that can't be one** are refused: at different sites, or both read by SNMP. If neither has a MAC
  address, the device couldn't be recognized again.
- **The timelines of both devices say who decided it, and who took it back.** That comes from the decisions, not from
  events, so a decision that was undone is still there. The event of a merge is left out if a person made it: the
  decision says the same, and by whom.

**What it doesn't do.** An address without a MAC address that's part of a device is a new device once it has
been quiet for long enough: nobody can tell that it's the same one. A merge from before there were records is undone by MAC
address, and a shared address goes to its last one as a whole. The same goes for a split without a merge before it. Events and
alerts stay what they were: with the device that they were about at the time. Evidence from before a merge that arrives
after it is weighed as if the two had been one.
