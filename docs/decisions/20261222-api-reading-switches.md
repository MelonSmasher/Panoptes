# Settings for reading switches and routers

**Context.** An administrator says which switches, routers and access points are read over SNMP,
which eye does it, and with which credentials. `InfrastructureService` is the API for that.

**Decision.**

- **Credentials go in and never come out.** The API shows the version, the user and the
  protocols. In Postgres, they're encrypted with `PANOPTES_SECRETS_KEY` and bound to their row.
  They leave the server in the sealed config of the one eye that polls the device.
- **Whoever changes the address or the port has to enter the credentials again.** Otherwise
  someone with a session could have a community string sent to a device of their own.
- **SNMPv3 with authentication and encryption is the default.** Leaving out the encryption takes
  a "none". SNMPv2c, no encryption, MD5 and DES work, and come with a warning.
- **The address has to be the organization's:** private, in an owned network, or in a range that's
  attached to the eye. The device has to be in an address space that the eye's host has routes to,
  or that it's attached to. An excluded address is refused.
- **That stays true.** Another address space for an eye's routes, another or no range, or an owned
  network that goes away is refused if an eye then read a device that it mustn't. The message says
  which device it is.
- **Turning polling off means choosing no eye.** The credentials stay. An eye that's shut out or
  offline stays the device's poller, and the page says so.
- **Only saved settings can be tested.** The command to the eye has the device's ID and the
  config's version, and nothing secret.
- **An eye that can't read a switch has one problem for it,** and not one for each table.
- **Ports that are set by hand are part of the settings,** as edge or as uplink. They go by their
  name on the device, so one can be set before the device has been read.
- **The api encrypts credentials again when it starts** if there's a new key in front.

**What it rules out.**

- One set of credentials for many devices. Each has its own copy for now. A shared set can come
  later as another table, with a reference to it.

## Suggestions

**Context.** Nobody knows all of their switches by heart, and many of them announce themselves.

**Decision.**

- **A device is suggested if it says over LLDP or CDP that it's a bridge, a router or an access
  point,** to an eye or to a switch that's read, in the last 7 days. Phones say that they're
  bridges too, and aren't suggested.
- **Panoptes sends nothing to a suggestion.** It doesn't try default community strings either.
  SNMP's own system answers therefore only come from devices that somebody has added.
- **Announcements belong to the same device if they have the same MAC address, or the same
  management address in an address space.** Names only count if there's neither.
- **What's read already isn't suggested,** going by its addresses, its ports' MAC addresses, and
  what ingest has recognised. An excluded address isn't shown, and a device that has no other
  isn't suggested.
- **If it isn't certain which address space an address is in, it isn't filled in,** because the
  credentials would go there. That's always so for what a router with VRFs in several of them has
  heard. For an eye, a range that has the address settles it. Such a device is only left out if a
  device with its address and its name is read already, or if its MAC address says so. Being
  suggested once too often does less harm than being hidden by a device in another network.
- **Suggestions are worked out on every call** and aren't kept. What's kept is which ones somebody
  has dismissed, by the MAC and management addresses that they had. A new switch at the address of
  a dismissed one is suggested, if both have said their MAC addresses.
