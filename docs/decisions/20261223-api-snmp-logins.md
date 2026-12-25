# SNMP logins that several switches take

**Context.** Every switch had its own copy of its credentials. Whoever changed a passphrase had to enter it
once for each of them.

**Decision.**

- **A login has a name and the credentials.** A switch takes one, or has its own. Changing a login once
  changes it for all that take it, and their eyes are told in the same transaction.
- **A switch that takes a login still has its copy,** encrypted for the switch. An eye's config is made
  from that, as before. So the version before this one can live with the data. If that one gives a switch
  other credentials, those count, and the switch has its own again.
- **A login goes to whoever is at an address,** so having it sent where it didn't go before asks for the
  password: for a new switch, another address, address space, port or eye, and another login. Without a
  login, another address or port still takes entering the credentials again. If nobody reads the switch,
  nothing is sent, and choosing an eye later asks.
- **Switches with the same credentials are offered to share a login,** with their networks and eyes. It
  never happens by itself. The server compares the credentials, and never says what they are. Sharing
  changes nothing about how the switches are read, and no eye is told anything.
- **Changing a login doesn't ask.** What's sent then is what somebody has just entered, and it goes where
  the old one went.
- **A login has a revision,** which goes up when its credentials change. Which switches have accepted
  which revision can be counted later.
- **VRFs keep their own community strings** when a router takes a login with SNMPv2c. With SNMPv3 there
  are none.

**What it rules out.**

- Deleting a login that a switch takes.
- Limits on where a login may go. Those will belong to the networks that it's used in, not to the login.

**Known.** An administrator can find out whether a guess is right: enter it for a switch, and see whether
it's offered to share a login. They can do the same by having a switch tested.
