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
- **Keys that were shut out are shut out from the restore on,** and not from when it was: the message bus only hears of recent ones. If an eye has enrolled
  again since the backup, its page says that it has to do that once more, and not that somebody has shut it out, unless somebody has done so since.
- **Versions can know different things.** Each kind has its part of the file, and what a version doesn't know stays as it is. If a version that doesn't know
  a kind restores the database, the next start of a newer one brings it back, except for what people have changed in the meantime. So a kind that's to be
  written down in another way gets another name.
- **A file that can't be read is left alone,** because it can be there again later. One that makes no sense is put aside, and the doctor says so. If its disk
  doesn't answer for 10 seconds, the installation starts without it.
- **The clock can have been wrong.** Which restore it was says whether the file knows it, and not which came first. A backup that seems to be from after its
  own restore counts as older than all that's in the file. And nothing gets an earlier time than the clock has ever shown.
- **Whoever restores a backup sees what came back,** what's gone again, and what couldn't be brought back, by name.

There are no passwords in the file, and only the application can read it. It has IDs, networks and addresses, MAC addresses and SNMP engine IDs of gear,
names of eyes, workers and switches, the reasons that people gave for exclusions, who has chosen gear, and when logins were entered.

**What it doesn't have:**

- On a new host, the volume isn't there, so that's as in the backup. Every backup has the file as well. If there's a newer one next to the one that's
  restored, and the same key opens it, its file counts, and only for what's stricter: it can be from a copy that somebody has tried something with.
  `stricter.go` says of each field which value is the stricter one, and a test wants every column of these tables to be there, or a reason why not.
  It doesn't have which devices were deleted, because a new host is the way to get one back.
- Devices that aren't scanned, pictures that aren't taken, networks for visitors, and the sites of workers are as in the backup, for now.
- People, keys and channels for messages that were removed since are back. `docs/operations.md` says so.
- If somebody puts the volume of the database back by themselves, without `restore.sh`, only the log of changes tells. What gear to leave alone counts as
  taken back then.

If somebody can change something new in the web UI, a test asks whether that keeps anybody away, see `Actions` in `keepaway`.
