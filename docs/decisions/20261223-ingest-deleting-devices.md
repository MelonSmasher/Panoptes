# Deleting a device for real

**Context.** Devices are hidden after a while, and never deleted. What Panoptes knows about somebody's phone shouldn't stay
for good. But what's deleted can't be brought back, and a leftover that points to a device that's gone would do harm.

**Decision.**

- **Only a function in the database deletes,** `delete_device`: one device each time, with what became a part of it. The
  application has no right to delete anything from the history, before and after. It leaves a note in `deleted_devices` that the
  application can't remove.
- **It locks first, and then looks whether the device may go:** the scans, the addresses and the devices, again until nothing has
  been added while it waited. By hand, it's told which parts the administrator was shown, and deletes nothing if they're others by
  now. Whoever writes about a device from elsewhere locks it too, or looks again, and writes nothing if it's gone.
- **It goes by `device_stores`,** which has the same list as `internal/ingest/deletion/stores.go`: which rows of each table
  go, and which change. Only migrations write it. If the two lists aren't the same, nothing is deleted. A leftover that ingest
  would trip over can't happen: foreign keys refuse the whole deletion then.
- **Both ways are off until the owner turns them on,** on the page about old devices. Any administrator can turn them off. By hand,
  only administrators can delete, and they're asked again who they are. A network device in the settings has to be removed there first.
- **By age, a mistake in the settings can't take what's in use.** The shortest is 180 days, or 90 for a device that makes up its MAC
  address, and it has to have been hidden for a week. Only days count on which all eyes at its site were there for at least 6
  hours (`watched_days`): otherwise everybody would go after an eye was broken for months.
- **People are told a week before.** Days only count since they're noted, so the first ones go more than a year after somebody has turned
  it on, when nobody thinks of it. A notice stops to hold when it's turned on again, when devices go sooner, or after a month without
  any. Then there's another one, and another week. How many went is told once a day.
- **Evidence from before the deletion doesn't bring it back.** An eye's outbox can be a week behind, so for that long the
  database keeps a keyed hash of each MAC address. That also goes for tables of switches that were stored before, and for
  neighbors that name it. Without a MAC address, as behind a router, nothing can tell, and the address gets a new device.
- **What a router still has in its cache doesn't bring it back either.** Many never forget an entry. So the database keeps which entries
  routers had when the device was deleted (`deleted_entries`, with the hash instead of the MAC address), for as long as they have them.
  Such an entry counts again once the router has just reached the device, or has forgotten it and lists it anew, or somebody else has
  seen it. A router that doesn't say whom it reaches has to forget it first. Only a complete reading shows that it has, and an entry that
  says nothing of the host now, because of proxy ARP or an unknown VRF, is still there. One gap is left: if a router garbles the MAC
  address or the index of an entry once, the eye leaves that entry out and doesn't say which, so the device comes back.
- **Ingest asks twice whether somebody was deleted:** before it works on a batch, and at its very end. One deletion runs at a time in
  an organization, under a lock. If one came in between, the batch is done again, and this time it keeps deletions out until it's
  over.
- **Leftovers are looked for twice,** an hour later and a week later, because a role can be that far behind.
- **A restore doesn't bring back what people deleted,** on the same host. The IDs are also in a volume that `restore.sh` leaves
  alone, with the time after the deletion was over: a backup that was made in the middle still has the device. On another host they all
  come back.
- **But nobody else's history may go because of that.** If the device has parts in the backup that nobody deleted, or something in
  it is a device's that stays, it stays too, and the log says so. The volume then forgets it: people use it again, and it mustn't
  go months later, once that's over. What was deleted together with it stays as well, whichever of them the backup has, because it
  would take along what they had in common. The page can't always say so beforehand.
- **If something of a device is another one's now, its ID is never written down** (`parted_devices`), because somebody has split it,
  or a rule has given one of its MAC addresses away. A backup from before has it all in one, and can't tell. Whoever deletes it is told
  before that a restore can bring it back. They're also told if it was there already when somebody restored a backup: a newer
  one can know more than this database.
  If one side of an undone merge was deleted before the migration that remembers it, the survivor can still be promised too much.
  Rolling that migration back and applying it again loses the warnings saved for undone merges.
- **Conflicts in the timelines of others** keep the time and the address. The ID and the MAC address there are overwritten.
- **Raw readings don't outlive the device.** Stored switch and router tables (`infrastructure_snapshots` for the five host-bearing
  methods), incomplete snapshot chunks (`snapshot_chunks`), and set-aside messages (`bus_set_aside`) that carry one of the
  device's MAC addresses (or its ID, for snapshot chunks and set-aside messages) are dropped when it's deleted. The next poll brings
  the switch's own data back, and nothing else counts as gone or moved in between. Dropping a chunk of a snapshot that is still
  arriving loses that one reading for the other devices in it until the next poll, and its other chunks age out within 7 days. If a
  switch's neighbor table is dropped when its only neighbor is deleted and an older out-of-order reading arrives before the next poll,
  a neighbor that had left can briefly count as current until the next poll clears it. Raw readings are only searched for MAC addresses
  and IDs, and not for the device's name or serial number.
- **What stays:** older entries in the log of changes, script queries (`script_log`) for 90 days, the event bus stream (`evt.>`)
  for 7 days, set-aside messages for up to 30 days if they arrive after the deletion, messages that were sent, digests that name the
  device among others for up to 90 days, and backups.

**It isn't proof against somebody who has taken over the application.** They could make themselves an administrator, or claim that
nobody has seen a device for years. They can still only delete whole devices, one by one. Each leaves a note, which proves that
something was deleted, but not by whom.
