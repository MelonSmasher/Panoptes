# Pictures of VNC screens

**Context.** A VNC server without a password shows its screen to anyone on the network. A picture of it tells people at a glance
that something is open, and what.

**Decision.**

- **Somebody allows it for each device,** and it's off until then. There's no switch for the whole installation. x11vnc, as it's
  usually started, ends when a viewer leaves, and servers that are set to never share disconnect whoever is watching. Up to the
  moment when a server hears whether the viewer shares, x11vnc sends the same bytes as TigerVNC and QEMU, so a worker can't tell
  beforehand. That was tried with x11vnc, TigerVNC, TightVNC and QEMU, but not with RealVNC and macOS.
- **The job names the port.** A worker never looks at a screen because it found one, and at most once in a job. The server
  allows a look once a day, whatever came of the last one.
- **Our own client,** which speaks as little of the protocol as it can: it always asks to share, never tries a password, and
  sends no key, pointer or clipboard. A test compares every byte that it says.
- **If the port is gone at the first scan after a look, that was most likely us.** The page says so, and it takes another yes. A
  host that's asleep says nothing about that, and neither does a server that never noticed the viewer.
- **A picture is there for as long as everybody can see the screen.** It goes, with its text, when a password is wanted or
  somebody takes the permission back. While somebody watches who doesn't share, the old one stays.
- **Being turned away, or asked for a password, is no error.** The page says it in a sentence of its own.
- **Of a very big screen, the picture has the upper left 2560 x 1600 pixels.** The page says that too.

**What this doesn't settle.** A server can end some time after the look, and not at once. Then the next scan still finds it, and
the page says nothing. A person at a screen that asks may be surprised, although somebody has allowed it.

**Rules out.** Trying a password, not even an empty one.

## Frequency and storage for screens and cameras

Issuing a job reserves each dedicated port for 20 hours, even if the worker never replies.
Only the first delivery may use that permission. The reservation says nothing about what the worker saw.
A changed permission invalidates the old grant. Work already delivered can still run, but its result
cannot put the picture, its text or its look back under the old grant.

The scheduler allows two screen and two camera uploads per job. At 5,000 devices with one job each,
20,000 JPEGs of up to 1 MiB take at most 19.5 GiB per round, before web pictures and database overhead.
At 16 KiB per picture the general text budget would be 312.5 MiB. Cameras have no OCR, so the two
screen slots actually allow 156.25 MiB. Seven daily rounds of uploaded but unclaimed files can approach
137 GiB. These are per-round estimates. Pictures on other ports or addresses can remain in the inventory.

Routine cleanup removes observations older than 90 days. A camera login, a password prompt and a screen
that disappeared after viewing remain recorded. A password prompt clears the picture but does not itself
disable future checks. A login or a disappeared screen requires renewed permission.
