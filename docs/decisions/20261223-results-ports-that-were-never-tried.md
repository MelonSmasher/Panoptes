# Which ports a scan tries, and which open ones are news

**Context.** A scan tried the ports of its profile and no others. So a port that somebody had found by trying all of
them stayed open for good once that was switched off again, and most of the high ports that devices announce over
mDNS were never tried. Trying them means that many ports turn out to be open that nobody had looked at.

**Decision.**

- **Every job also tries the TCP ports that were open on the device in the last 30 days** (up to 1,024, first those
  that nobody has seen for the longest time), **and up to 64 that it announces** over mDNS or as the address of a UPnP
  description, the oldest first. They're in the job's list of ports, so every worker understands them.
- **They're only tried at the device's own addresses,** and exclusions, ranges that aren't scanned and the ports that
  are only listened to hold as before. If a device announces raw printing, or a protocol of machines or medical
  devices, on another port than the usual one, that port isn't added: a worker would send an HTTP request there.
- **`tried_ports` has which ports have been tried** on each device at each address. A port counts once it was tried
  while the host answered something. A device that comes back finds its own again, and another one starts from nothing.
  For addresses that were looked at before the table existed, it's the profile's ports.
- **A port that's open at the first try is no news, and there's no event.** Nobody knows since when it's open. It
  isn't marked as baseline either: those go into a digest about networks that are new. It's on the device's page and in
  its timeline. A database that's open to anyone is still told about at once.
- **A port that has been tried before and is open now is news,** with two exceptions: a service that the device
  announces has gone there from another port, and then the old port's end is no news either; or it isn't one of the
  usual ports, and had the same service in the last 30 days.

**What it rules out.** An alert that a device has something on a high port that it didn't have before, unless the port
had been tried. Where a UPnP device had its description before isn't kept, so if that moves, the old port's end is
news. Anybody on a network can announce services in another device's name. That can have a worker try up to 64 ports
of that device, or keep it quiet about one that moves, but it doesn't keep a port off the page.
