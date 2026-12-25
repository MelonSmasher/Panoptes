# How an eye polls switches and routers

**Context.** An eye's config has the infrastructure devices that it polls, with their SNMP
credentials. `internal/snmp` knows how to read them. The eye decides when it may, and tells
people how it goes.

**Decision.**

- **The guard counts for SNMP too.** A device is polled only if the host reaches it through an
  interface that hostguard names. Without a route, the eye tries, and says so.
- **A device that something is wrong with is left out,** and the heartbeat says why. The others
  are polled. An exclusion that makes no sense still stops everything.
- **An excluded device isn't polled, and its status is "disabled".** An exclusion in the device's
  address space counts, and one that's for every address space. If two devices in different
  address spaces have the same address, an exclusion of one of them leaves out both.
- **Forwarding tables and ARP caches are read after a sweep that's complete,** on the switches
  that carry its VLAN and the routers of its range. The eye knows the VLAN's number from its own
  interface. For a VLAN interface on top of another one, and for a routed range, it doesn't.
- **A test of a device goes by what's in the config,** never by settings in the command, because
  eyes log commands and nobody encrypts them. The command names the version of the config that has
  the settings to test, and the eye waits up to 10 seconds for it.
- **A test runs beside everything else,** for 25 seconds at most, and there are at most 8 of them.
- **"Waiting for credentials" is a warning, and no problem of the config.** An eye that has just
  enrolled doesn't have them yet, and does everything else meanwhile.
- **A table that a device doesn't have is mentioned, and the method still counts as good.**
  Hardly any device has them all. What looks wrong about a missing table is what a test says.
- **When a device can't be read at all, each of its methods has that error.** A person sees the
  same reason wherever they look.

**What it rules out.**

- Trying credentials before they're saved. A page that wants that has to save the device first.
