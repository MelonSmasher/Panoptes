# A restore brings back what keeps eyes and workers away

**Status:** decided on 26 December 2026.

People exclude an address because a device there can't take it. They say that a range isn't to be scanned, leave a switch alone, or shut an eye out
because somebody has stolen it. After a restore, all of that was as in the backup, and eyes and workers went there again within minutes.

**So the database isn't the only place that has it.** `internal/ingest/keepaway` writes a file for each organization into the volume `deletions`, which
`restore.sh` leaves alone. The replay reads it before anything else has started.

- **It has the state, not the changes.** Whatever couldn't be written down once is there the next time. The api writes it after each change, and ingest
  looks every few minutes. If the disk is full or away, a change is made all the same, and the doctor says so.
- **What the backup doesn't have comes back. If both have it, the newer one counts.** Each entry has the time of its last change.
- **What somebody has taken away is what the log of changes says.** That something is missing says nothing: the database can be an older one. If in doubt,
  nobody goes there. The backup's own log counts as well, if somebody has lifted something after the file got it, and that couldn't be written down.
- **Nothing makes an eye or a worker go somewhere new.** Ranges and networks that the backup doesn't have aren't made again. The exception is a range
  that isn't to be scanned: workers go to every private address, with or without a range, so somebody has to say no there. A switch that somebody has
  brought back into service only comes back at the same address and with an eye that the backup knows, or somebody else would get its login. If that login
  has changed since the backup, the old one isn't sent, and the page says why. A management network that's left alone is there as well, also if the
  backup doesn't have it: gear that somebody has set up would have it made again, and looked at. If the backup has the same addresses in another network,
  that one is left alone.
- **What somebody has set up makes no network with what the backup has,** if they've given it another login since, or if its network isn't in the backup and
  somebody has had a say in there. That network would send an old login to all new gear, or a login to gear that somebody has left alone. The gear itself
  is read on, and whoever restores the backup sees which one it is. A network that only Panoptes has made is made again.
- **What's read and swept goes on.** If somebody has replaced an eye or a login by one that the backup doesn't know, the one before it does what it did
  at the backup, with today's limits. Nothing new gets that login, also when networks go on an hour after a restore, until somebody has entered the login
  again, changed the network, or had gear looked for there. The network has a list of its old logins and eyes, and its page says why it waits. What
  somebody has set up by hand is read on if its network is left alone since.
- **What a backup can't take isn't forgotten.** If it doesn't know the eye of a range, say, the file goes on having all of it, with its time. Somebody can
  have restored the wrong backup, and the right one takes it. The same backup restored twice gives the same.
- **Only what people do counts as their word.** Panoptes changes networks by itself, and that doesn't undo what somebody has said.
- **Networks go on as they were,** with what people have pressed for, if the file was checked until at most 20 minutes before the old installation
  stopped, and nothing about the network, its eyes and its logins is different. The same goes for community strings. Otherwise, those that go on by
  themselves do so an hour after the restore, and in the others, somebody has to press again.
- **Every eye gets a new config.** One that was away when somebody excluded something has the same config as the backup, and would count as up to date.
- **If somebody has taken something away for good, nothing else in the same place comes back either.** The backup can have one there that the file never knew:
  somebody has made it again after the wrong backup, say, and taken that one away.
- **If somebody has taken something away and made it again, only what's stricter counts for the one in the backup.** It has another ID then, and the file
  doesn't always know that the first one was taken away. Gear that's left alone in a network stays so, and nothing new gets the logins that the network has
  in the backup until somebody says which one it is.
- **Of trying every port, only a no comes back.** A yes is one to what the page has said about it, so somebody has to say it again.
- **A device can be missing from the backup.** A request to leave the device alone or to forbid pictures of its camera or screen waits for its
  MAC addresses. While we only know its former IP address in the same address space, apply the restrictions provisionally. An address match can never
  grant permission. When the device turns up elsewhere, remove only restrictions that were temporary and have no other claimant. Explicit choices made
  before or during that time survive. If there was no MAC address to begin with, use the old address in that address space only to apply restrictions.
- **If nobody may take pictures of cameras any more, no device says that it has one.** There are no pictures in a backup, but the database in it still
  refers to them.
- **A worker that somebody has moved to a site that the backup doesn't know scans nothing** until somebody says where. It keeps its sites from before, because
  one without any would scan everything in its address spaces, but it loses the address spaces.
- **If a login was entered again or deleted since the backup, nothing new gets the one from the backup,** whichever network goes by it. The file has when each login was
  entered, and not the login.
- **Keys that were shut out are shut out from the restore on,** and not from when it was: the message bus only hears of recent ones. If an eye has enrolled
  again since the backup, its page says that it has to do that once more, and not that somebody has shut it out, unless somebody has done so since.
- **Versions can know different things.** Each kind has its part of the file, and what a version doesn't know stays as it is. If a version that doesn't know
  a kind restores the database, the next start of a newer one brings it back, except for what people have changed in the meantime. So a kind that's to be
  written down in another way gets another name.
- **A file that can't be read is left alone,** because it can be there again later. One that makes no sense is put aside, and the doctor says so. If its disk
  doesn't answer for 10 seconds, the installation starts without it.
- **The clock can have been wrong.** Which restore it was says whether the file knows it, and not which came first. A backup that seems to be from after its
  own restore counts as older than all that's in the file, except for what its log of changes has from later. And nothing gets an earlier time than the
  clock has ever shown. If the clock had gone back when something was noted, a backup can only seem to be from after that, so whatever is stricter counts.
- **An older version can have restored the database in between,** and somebody can have made a backup after that. Nothing that people had said before is in
  there. So the file has all restores that it knows of, and if there are several that it doesn't know, the oldest of their backups counts.
- **Whoever restores a backup sees what came back,** what's gone again, and what couldn't be brought back, by name.

There are no passwords in the file, and only the application can read it. It has IDs, networks and addresses, MAC addresses and SNMP engine IDs of gear,
names of eyes, workers, switches and logins, the reasons that people gave for exclusions, who has chosen gear and decided about pictures of cameras, and when logins
were entered.

**How a restore chooses the restrictions for each organization**

A surviving local file takes precedence. Otherwise the script stages the file from the newer archive if available, or the selected archive’s
own file. Both staged filenames include the restore ID. A retry with a different archive ignores files left by an earlier attempt. The script
and the migrator must agree on the staging format. The database may contain more recent decisions because the backup saved the file first.
Neither staged copy can broaden permissions or resume paused operations. Backups without a file cannot supply the history of missing devices.

The migrator replays deletions for every organization before publishing any local limits. During publication it saves the previous files and
records which organizations had no file in a private undo record on the deletions volume. If a write or completion marker fails, the migrator
restores those originals. Only after the script verifies the replay and clears the pending token does normal startup check the replay ID and
discard that undo record. An interrupted attempt is rolled back before the next restore reads local limits. Keep the deletions volume
intact and repeat the restore with `--replace` if the script reports an incomplete replay.

**What it doesn't have:**

- On a new host, the volume isn't there, so that's as in the backup. Every backup has the file as well. If there's a newer one next to the one that's
  restored, and the same key opens it, its file counts, and only for what's stricter: it can be from a copy that somebody has tried something with.
  `stricter.go` says of each field which value is the stricter one, and a test wants every column of these tables to be there, or a reason why not.
  It doesn't have which devices were deleted, because a new host is the way to get one back.
- People, keys and channels for messages that were removed since are back. `docs/operations.md` says so.
- If somebody puts the volume of the database back by themselves, without `restore.sh`, only the log of changes tells. What gear to leave alone counts as
  taken back then.

**What's known, and stays so:**

- The first version with this file, of 26 December 2026, didn't note the places of what was taken away. If somebody had made something again there after the
  wrong backup, and then taken it away, the right backup brings the first one back.
- Only one thing may go wrong at a time. If the clock goes back between two backups, and one of them is restored on a new host after that, or on one where the
  disk with the file was away, or after an older version has restored something, the older one of the two can count as the newer one: nobody has a file that
  knows what the clock has shown.

**How it's tested.** People do these things in an order that nobody has thought of: they restore the wrong backup, make something again, and restore the right
one. So `TestIntegrationInAnyOrder` plays random stories and only knows two sentences: nothing is allowed after a restore that somebody has last forbidden, as
far as the file or the backup can know that, and no login goes to new gear where nobody has put it. If a story goes wrong, it's made as short as possible, and
goes into `inThisOrder`. `PANOPTES_TEST_SEEDS=1000-5000` looks through more of them.

If somebody can change something new in the web UI, a test asks whether that keeps anybody away, see `Actions` in `keepaway`.
