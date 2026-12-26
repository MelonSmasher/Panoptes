# Web servers are asked by the names that others know them by

**Context.** Caddy ends the TLS handshake if nobody names a site that it has, and other web servers have a bare error page for that. The worker
connects to addresses, so such a port stayed empty: no certificate, no page, no software.

**Decision.** A job has names for each address, and the worker asks by them where the address alone gets nothing.

- **Whose names:** first the one that got an answer there the last time, then reverse DNS, a computer of a directory whose name leads to the address in DNS, a DHCP server's lease, and the names in a certificate that the
  address has shown. Only whole names, no wildcards, and nothing that a page or a banner claims. The server gives three, the protocol takes 100.
- **When:** the port ended the handshake before it said anything of itself, or answered 421, or 404 as a Go program does or with a certificate that Traefik or
  Kubernetes' ingress made up. On 443 and 8443, hanging up without a word counts as well.
- **Whom not:** machines, medical devices, and whatever nobody has classified yet. It goes with the further questions, after every port has been tried.
- **How:** the worker doesn't look the name up. It connects to the address that it scans anyway, and says the name in TLS and in the Host header.
- **What's kept:** the first real answer, whole, with the name in `asked_as`. It's never mixed with what the port says to nobody in particular.
- **What it costs:** a connection or two for a name that doesn't fit, about six for the one that does, and four ports of a device at most.
- **Its picture** is taken by the name as well. The browser has no way to look a name up: its proxy leads this one to the device's address, and any other nowhere.
- **It's no news.** A site that's found by its name was there before. If nobody may ask for a while, what the name got stays for seven looks.
- **If the name gets nothing any more, and another one does,** that goes into the digest: another certificate, or another page.

**What it doesn't do.**

- One port has one answer. Several sites on it would be a list beside that.
- A proxy whose sites have no name in DNS for its own address only shows as "probably".
