# A login changes device by device

**Context.** A new passphrase used to count for all devices of a login at once. Every device that didn't have it yet wasn't
read until somebody had set it there, so whoever changed one had to hurry through the whole building.

**Decision.**

- **Somebody enters the new login once.** Nothing else has to be done in Panoptes, for no device.
- **Each device is read with the login that worked last.** Its eye tries the new one once an hour. Once the device has
  answered to that, the eye never uses the old one again, and the server deletes it.
- **No account gets locked by trying.** The eye counts what a device can take for a wrong passphrase, across restarts. While
  both are in use, that's three an hour at most: two with the old one, and one with the new one. It can be four, once, if the
  login is changed in the middle of a reading, and the device says nothing to a wrong one. If it refuses it, the reading is over. A try that didn't end the change sets the time of the next one, whatever the
  device said to it, because one that takes the new login may still not let it read anything.
- **The page counts how many take the new one,** and names the others, each with the reason and what helps.
- **A community string never goes out next to SNMPv3.** Whoever enters one for devices with SNMPv3 has decided, so it counts at
  once, as before. Center and eye both see to that, because a center of the version before can write one into a change.
- **What a device has refused in the hour before a change counts too.**
- **A restart is no reason for another try.** If a device refuses its login, the eye waits longer each time, also without a change, and
  goes on with that after a restart. With a newer config it tries at once, because somebody may have corrected the login.
- **A new login works once it can read interfaces,** if the old one could. One that may only read what the device is would lose
  everything else. Only a complete reading says that the old one can't. Until there's one, the new one is asked again every ten
  minutes.
- **No device is left without a login.** If one takes the new login, and doesn't answer the question for its interfaces, that's enough
  once it refuses the old one, or hasn't answered to it for an hour.
- **Only a login that worked is kept.** If one is changed again before any device has answered to it, it's gone. So is one whose
  key is gone.
- **After each start, the center writes one more config** for the eyes whose devices are changing. A center of the version before may
  have written one without the change in between.

**What it rules out.**

- Setting the passphrase on the devices. Panoptes only reads.
- Going back to the old login. Whoever needs that enters it again.

**Known.**

- If a login is changed again before the first change is over, each device keeps the one that worked last and the newest. A
  device that has the one in between isn't read until it has the newest, even if its eye has just seen that it takes it, and
  the server doesn't know yet.
- The limit costs readings. While a login is being changed, two lost answers in a row, or a restart of the device in the middle
  of a reading, can mean up to an hour without any. Otherwise, it's a minute.
- "Test" isn't limited. Somebody presses it who has just set something on the device, and each press can send one more
  message with either login.
- If a device gets another address in a network with gear during a change, it's looked for there with the new login, once an hour for as
  long as the change lasts. That's three messages if it says nothing to a wrong login. It can't have the old one there: nobody knows
  yet whether it's that device.
- The count belongs to one eye. A device that moves to another one starts there from zero, and if the first can't be reached, it
  goes on as well. An eye that has lost its file, or can't write it, also starts from zero, and tries the old login again where the
  new one had worked, until the server has heard of that. If the clock is set forward and the eye restarts, it forgets the tries
  from before.
- An eye of the version before doesn't know about changes. It goes on with the old login, and the page says that it has to be
  upgraded. So the eyes are upgraded before a login is changed.
