# Fifty iPhones, and devices that nobody has seen for long

**Context.** Phones of a kind all call themselves the same, and a list of fifty iPhones says nothing. Devices that
nobody has seen for long leave the lists. The settings called them forgotten, but nothing of theirs is deleted.

**Decision.**

- **A generic name gets the end of the MAC address: `iPhone ·91:3f:a2`.** It always does, and not only once there
  are two of them. Otherwise a device would be called something else as soon as another one arrives. It's the same on
  the pages, on the map, in the timeline, in alerts and in files. With several MAC addresses it's the lowest one that
  isn't made up. If another device has it in another address space, the address space is added. Without a MAC address
  it's the IP address.
- **Package called decides it,** in one SQL expression, with one list of patterns. What people named stays as they
  wrote it. `DESKTOP-…` isn't generic, since Windows makes up another one for each computer, and neither are names
  that people number themselves, such as `pc-12`. A device that calls itself something with such an ending gets the
  real one behind it.
- **The index keeps the plain names.** So `hostname:iphone` finds all of them, and nothing that's saved finds
  anything else than before. In CSV files, `name` is what the pages say, and `hostname`, the last column, the plain name.
  Alerts about a changed name quote what the device said, before and after.
- **"Hidden" is the word for a device that nobody has seen for long.** That's 90 days, 30 with a randomized MAC address,
  so that a vacation doesn't do it, and one if nothing has ever vouched for it. The next sighting brings it back with
  its history.
- **Hidden devices have a list of their own, from Postgres** (`ListHiddenDevices`), with a search by name, MAC address
  and IP address. In the index, every search, alert rule, trend and file would have to leave them out. The status is
  still `retired` in the database, in the API and in the lookup's answers, because programs read those.
