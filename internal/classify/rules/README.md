# Rules for the kinds of devices

Each file is a list of rules. A rule says what a device is if something about it fits:

```yaml
- id: airprint
  type: printer
  strength: strong
  why: Printers announce this service for AirPrint and driverless printing.
  if:
    mdns: {service: [_ipp._tcp, _ipps._tcp]}
  unless:
    mdns: {text: {rp: printers/}}
  yes:
    - mdns: [{service: _ipp._tcp, name: Office}]
  no:
    - mdns: [{service: _ipp._tcp, name: Office @ tower, txt: {rp: printers/Office}}]
```

- **`type`** is one of Nmap's names for kinds of devices; `Types` in `classify.go` has them.
- **`strength`** says how often it's right when it fits. `certain`: nothing else does this. `strong`: hardly
  anything else. `likely`: enough on its own if nothing speaks against it. `hint`: only counts together with others.
- **`over`** lists types that the device isn't, whatever other rules say.
- **`yields`** is for a rule that only counts if the others don't settle what the device is, or only that it's a computer.
- **`if`** has the conditions. All have to fit. In a list, one is enough. What's within one `mdns`, `upnp`, `service` or
  `lldp` has to fit the same service, announcement or neighbor.
- **`answers_as`** is `printer`, `ups` or `storage`: what a device has given values for when it was read by itself over SNMP.
- **`unless`** is an exception, in the same form.
- **`yes` and `no`** are examples, and the tests go through them. Every rule needs one that it fits.

A rule can say something else than a type: who made a device, its model, its firmware, its operating system and whether it's a virtual machine. It has
`says` in place of `type`, and never both, because how sure it is and what's an exception can differ:

```yaml
- id: arista-runs
  strength: certain
  why: Arista's switches say so.
  if:
    snmp: {description: "Arista Networks EOS version {firmware:*} running on an Arista Networks {model:*}"}
  says: {maker: Arista, model: $model, firmware: $firmware, os: eos}
```

- **`{firmware:…}`** takes a part out of the text, and `$firmware` puts it in. In there, `*` stands for everything up to what
  comes after the part, or to the end of the line. A part is called `maker`, `model`, `firmware`, `serial`, `asset`, `os` or `version`, or `_` if
  nobody needs it. A version that's in several fields has the parts `release`, `major`, `minor` and `build`, and
  `firmware: "$major.$minor-$build"` puts it together. If one of them is missing, it isn't said at all. An `os` has to be the name of one that's in `systems.go`. If a firmware or a version has no digit or has a space, the text doesn't fit. In a list, the first pattern that
  fits counts, so the longest goes first.
- **`os`** is a key from `systems.go`. A product with a system of its own is below the one that it's built on, and what speaks
  for one never speaks against the other. `version` is the system's, for "on Linux 3.9.8".
- **`virtual`** says that it's a virtual machine, and on what: a key from `virtual.go`, or `other` if nobody knows. `virtual: "no"`
  is for a computer that runs virtual machines itself, and goes before all others. `if: {guest: "*"}` fits the addresses that
  hypervisors give, and `$virtual` is which one. `snmp: {interface: …}` looks at what a polled device calls its network cards.
- **`yields`** is for what a port says: that can be a program in a container. If something else says what the machine runs, it
  doesn't count against that.
- **`group`** is for rules that look at different things and mix up the same ones, such as iPhones and iPads. They count once.
- **`med`** is what it tells its switch over LLDP-MED: `class`, `maker`, `model`, `firmware`, `serial` and `asset`. If the
  device is polled, none of that counts, and anything else that's certain goes before it, wherever its rule is.
- **`serial`** and **`asset`** are only there to be shown and found. No rule may go by it for anything else.
- **Names** are never a reason for a system.
- **Only a `certain` rule is said plainly.** `strong` and `likely` are shown with "probably".
- **`untried: true`** is for a rule whose model hasn't been compared yet with what enough real devices of that maker are:
  three at least, all of them right. Then the model is shown with "probably", and one from the ENTITY-MIB goes before it.
- A `model` is what's on the box. Leave out a series, and what a stack says of only one of its units.

Texts are compared by whole words in any case, anywhere in the value. `*` stands for any letters and digits, so `AppleTV*`
fits `AppleTV11,1`. These are compared as a whole: `mdns.service`, `dhcp.options`, `protocol`, `capability`, `port`.

A rule that only looks at the manufacturer is `likely` at most: nearly all of them make something else as well. It can be
`certain` about who made the device, if that company's addresses are only on its own things. It never is for one that makes
chips, modules or network cards for others. Such a rule `yields`: what the device says of itself knows better.

Who made what's known about companies is in [companies.yaml](../companies.yaml), which has hundreds of them. `company: own`
fits those with that mark, and `$maker` is what people call the one that fits. `makes: webcam` fits those that make nothing
but cameras. To add a company, add a line there.

`others` there are companies that build for others. No rule sees them; the page says that nobody can tell the maker by them.

A rule that looks for ordinary words, or for a name that people also give to other things, is `strong` at most. "BMC" is a
management controller, and a company as well.

A `model` counts only if the rule names the service that it's from, and never from `_device-info._tcp`: servers announce there
that they're a Mac, for Time Machine or a nice icon.

A rule that's sometimes wrong should be a `hint`. Unknown is a better answer than a wrong one.

Raise `Version` in `rules.go` with every change, so that installations look at their devices again.

## Where they come from

The rules were written for Panoptes, one by one. None are copied or converted from another project's database:

- **Nmap** gives the names of the types, as published in its book. Nothing comes from its fingerprint files, whose license
  doesn't allow it.
- **Fingerbank** and similar collections of DHCP fingerprints weren't used, because of their terms. The few option lists in
  here are what common operating systems are widely known to send.
- **Names of services** are from IANA's public registry where they're in it (`_ipp`, `_airplay`, `_googlecast`, `_hue`,
  `_axis-video` and so on). The others are names that manufacturers use without having registered them.
- **What Synology's and QNAP's devices announce** is in the form of records that their owners have published.
- **SNMP numbers** are enterprise numbers from IANA's public registry.
- **What network gear says when it's polled** is in the form that the makers have published or that's widely known. The rules
  for it were tried with descriptions of about 1,400 devices that LibreNMS publishes for its own tests, and with some of
  Recog's, after they were written. Those for storage, SonicWall, Netgear, IP Office and Cisco's codecs were written after
  the form that such descriptions have, and their examples are made up. Nothing of those projects is in here.
- **Vendors** are names from the IEEE's public registry, with or without an ending such as "Inc". A test fails for one
  that no device can have.
- **UPnP types** are from the UPnP Forum's published device types, or are the manufacturers' own.
- **Titles, banners and vendor classes** are general knowledge of what products call themselves. They haven't been checked
  against real devices yet.
