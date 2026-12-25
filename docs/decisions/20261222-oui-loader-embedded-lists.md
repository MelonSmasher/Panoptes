# A copy of the IEEE's lists is built in

**Context.** Vendor names come from the IEEE Registration Authority's public lists. Panoptes
has to work without internet access. The lists' terms aren't stated where they're published.

What there is, as of 2026-12-22:

- Debian's `ieee-data` package quotes the authority: "IEEE does not assert any copyright in
  the OUI Public Listing or attempt to restrict distribution of the listing in any way." It
  goes on to encourage people to get it from the IEEE, and to update it regularly.
  <https://metadata.ftp-master.debian.org/changelogs/main/i/ieee-data/unstable_copyright>
- In 2013, before that, the authority answered the same packager that it issues no licenses
  for the list, and that only its own copy is official.
  <https://lists.debian.org/debian-legal/2013/08/msg00003.html>
- Its current pages and questions and answers say nothing about using the lists.

**Decision.**

- `internal/oui/registry.txt` has the prefixes and the names, from the lists MA-L, MA-M, MA-S
  and IAB. It leaves out the postal addresses.
- `go generate ./internal/oui` updates it, and `Vendors.Refresh` fetches newer lists while
  Panoptes runs. Both get them from the IEEE itself.
- The names in the file are as registered. `Clean` shortens them at lookup, so a better rule
  doesn't need new lists.

**What it rules out.** Nothing for good: without the file, `Refresh` could fill an empty
registry. If the IEEE objects, that's the way back.
