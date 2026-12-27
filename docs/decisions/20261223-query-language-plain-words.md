# Plain words find names, and stored queries keep their meaning

**Context.** Somebody who types `kitchen` means the thing in the kitchen. A plain word only looked in what services say,
so it missed a device with that name. Saved searches, alert rules and trends have plain words too, and mustn't start to
find something else by themselves.

**Decision.**

- **A plain word is about the device:** it's called so, or one of its services says it. "Called" is its names, its notes,
  the tags that people gave it, and its MAC addresses if the word can be a part of one. Tags that Panoptes gives by itself
  aren't searched, so one can't bring about another. The rules for parts are those of `name:`, `note:` and
  `mac:`. Services are searched for whole words, as before. `kitchen ssh` finds a device called "kitchen" with a service that says "ssh".
- **Next to a filter on services it's one or the other.** `nas port:22` is a device called nas with something on port 22, or
  something on port 22 that says nas. The query becomes two alternatives, and the page says so and offers only the names.
  With several words the alternatives double each time, so four words are the most there. One that's excluded, as in
  `port:22 -nas`, is only about that service, as before.
- **Names come first.** What's called just that, then what's called something that begins with it, then the rest, each by when it was last seen.
- **A result says where the word is** if nothing else on it does: "Also called", "Its notes say", "Its MAC address is".
- **Who made it and its model are searched** since `query.Meaning` 3, as the page has them, with what a person has corrected. What's
  only probable isn't: `maker.probably:` has that.
- **Vendor and type aren't searched.** "MAC registered to" some chip maker says little about a device.
- **An alert rule with nothing but plain words is about devices now,** not about services, or it would miss what's found by its name.
  The form says so, and names `service.text:` for the other.
- **A key for scripts** only finds notes with plain words if it may read notes. What pictures say stays out.

**Stored queries keep their meaning.** There's a number for what queries mean (`query.Meaning`), and whatever stores a query
stores it too. When the meaning changes, a line in a table (`changes` in `internal/query/stored.go`) says what means the
same in today's words, and stored queries are rewritten: plain words became `service.text:`. A test fails if a table has queries and isn't in the list. What somebody typed is kept
otherwise, with its spaces and parentheses. It happens when the database is migrated, and again every so often, for
what a server that was still running has stored meanwhile. No rule starts over, and no trend jumps.

A test compiles more than 300 queries as they were before and as they're rewritten, and compares the searches.

**What isn't covered.** Bookmarks have the new meaning. If somebody saves a search with a server of the old version during
the seconds of an upgrade that has already rewritten it, that search gets the new meaning. Since `query.Meaning` 4, `version:1.18` finds 1.18.0
too and a stored one is written as `version:"1.18"`, so one that's saved in those seconds finds more until the next upgrade.
`NOT`, a bare range of addresses and single quotes were words before 4. A second step of 4 writes such stored searches so that the pages
read them as an alert does (`NOT ssh` becomes `not ssh`), and does nothing to what has 4 already. A word that
loses a quote in front, as `'cafe`, can be a part of a MAC address then, and one that gets quotes no longer finds what goes on after it.

**Left out, with the sites of web servers (2026-12-27).** A word that somebody types also looks at the names of sites, and so does one that's left out. Where a breakdown or a click has to say that such a word is only about services by now, it says
the sites as well: `-staging -port:22` becomes `-(service.text:staging) -(http.host:staging) -(port:22)`. A row only has its text, and whoever opens it has to find as many devices as it says.
