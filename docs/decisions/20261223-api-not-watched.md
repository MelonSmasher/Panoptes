# Saying that nobody is looking

**Context.** A device only counts as gone if somebody looked for it and it wasn't there. So while an eye is
offline, everything that it saw last still counts as here. That's right for the inventory, but pages said "here
now" for a device that nobody had looked for since yesterday, and drew its range as if somebody were watching.

**Decision.**

- **`NotWatched` says since when nobody has been looking, and who should be.** It's on a range in
  `ListOccupancy` and on a device in `GetDevice`. It isn't set if anybody is looking.
- **It goes by the watches that ingest writes down,** the same ones that the absence rules go by, and not by a
  guess from the last time that something was seen. A range behind a router is only looked at by a sweep, so a
  path check that fails counts. On a network that the eye is a part of, listening is enough.
- **For a device, it's those who saw it last, in the way in which they did.** Nobody else would notice that it's
  gone. A switch or a router is only read now and then, so it takes 15 minutes there, or two and a half times
  the last pause.
- **An eye counts as not looking after 5 minutes,** and as offline after 2, as everywhere else. So a restart
  doesn't show up on every page.
- **`offline_eyes` is for everybody who's signed in,** though the rest of what's known about eyes takes an
  administrator: the names of eyes are on devices' pages already, and whoever reads "last seen yesterday"
  has to be able to find out why. Events say it too, but they pass, and an eye can be offline for months.
