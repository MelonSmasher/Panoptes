# The list of ports over all switches

**Context.** Which ports are free, where a description is, which cable has two ends that don't agree:
people ask that about a whole network, and a switch's own page only answers it for one.

**Decision.**

- **`ListPorts` has fields to filter by, and no query language.** A port isn't a device, and the search
  finds devices. Each row has a query for who is on the port now.
- **Only ports where a cable goes in,** that the switch lists now. The member of a LAG has the VLANs and
  the hosts of the LAG.
- **Free for so many days** means that it's switched on and has been down for at least that long. Ports
  that are down and haven't been watched for long enough are counted apart, as `unsure`. Nobody should
  take the list for all there is.
- **Two ends are only compared if both are ports of switches that are read,** and there's exactly one
  neighbor on the cable that is one. VLANs differ if one end carries others than the other, or has
  another one untagged. That's also so if a switch simply doesn't know a VLAN that the other one has.
- **A cable whose ends don't agree is there once,** though both of its ends fit: by the one that comes first of
  those that the other filters leave. So with a switch or a site, it's the end that's there.
- **Who was there last** isn't set if nobody ever was. A host that turned out to be behind another switch
  never was.
- **The file has the same rows,** from `GET /api/v1/export/ports`. It counts, and is in the log, like any
  other export.
- **A cursor is how many rows come before.** The list changes only when a switch is read, so a row that's
  missed between two pages is rare, and it's there the next time.
- **First it's found out which ports are on the page, and then what it takes to show them,** by primary
  keys and for those alone. The first version did everything for every port, and with a bad guess of
  Postgres at the sizes, it compared each port with every other one: 16 seconds for 10,000 ports. A test
  counts the rows that Postgres looks at, with statistics and without them: at most 20 for each port.
