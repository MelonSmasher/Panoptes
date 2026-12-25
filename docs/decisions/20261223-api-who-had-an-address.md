# Who had an address at some time

**Context.** A firewall's log has an address and a time. With DHCP, whoever has that address now is often somebody
else. The bindings and their history say who had it then.

**Decision.**

- **Two ways to ask:** `ListAddressHolders` for people, with everybody who ever had the address or only who had it at
  a time, and `at` in the lookup API for programs (`?at=2026-03-01T14:05:00Z`, or `"at"` in the body). Without a time,
  the lookup API answers as before, and nothing is new in its answers.
- **`certain` says how sure that is.** It takes three things: the device was seen with the address shortly before or
  after that time, an eye was looking, and nobody else used the address. "Shortly" is two and a half times the pause
  between two looks, at least 15 minutes and at most two hours. An address that a device has had for a week was still
  somebody else's for an hour if nobody was looking then.
- **What it's made of is in the answer for people:** when the device was last seen there before that time and first
  after it, since when and until when no eye was looking, and who else it could have been. Each kind of evidence is
  kept for its own time: 14 days for when somebody was seen, 97 for what eyes missed. After that, `certain` only means
  that the device had it before and afterwards, and `watching_forgotten` says so.
- **Who never had it doesn't count:** whoever claimed an address in a contest and didn't get it.
- **A device that has expired still had it.** It isn't in the inventory any more, so there's only its MAC address and
  when it was seen, with the status `retired`. One that's a part of another now is that one.
- **Only who, and not what:** nobody knows any more which ports were open then or what was wrong with them. So an
  answer about the past has no services and no vulnerabilities, whatever the key may see.
- **How far back:** as long as the history is kept. Nobody there and nobody known look the same.
- **The log of lookups has the time that was asked about,** beside when somebody asked.
