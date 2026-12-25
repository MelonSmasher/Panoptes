# Open ports in the lookup API

**Context.** A lookup key says who has an address. What runs there is worth more to whoever steals
the key, so it's a group of its own, `services`, that's off unless somebody turns it on for a key.
The group for vulnerabilities works the same way.

**Decision.**

- **Each open port has its number, transport, protocol and CPEs,** and nothing that the service
  itself says: no banner, title or certificate.
- **Only ports that a worker has connected to.** What a device merely announces, such as over mDNS,
  isn't in there, because nobody has tried whether it's open.
- **They're those of the current holder,** by the binding's generation. A stale result has the
  ports that were open while it held the address.
- **Up to 1000 ports for each address,** the lowest first. A few hosts accept every connection.
- **The tags that Panoptes makes need the group too.** `database` or `cert-expired` say what runs
  there. Without the group, `rule_tags` is an empty list, whichever tags there are, so a new one
  stays hidden until somebody decides otherwise. The tags that people gave are part of the device,
  and every key gets them, even one that's called `database`.
- **The `ETag` covers the services,** so the answer can be kept and asked for again. Only answers
  with vulnerabilities are `no-store`, because those change without the device.
