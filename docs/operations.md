# Keeping Panoptes running

Run these commands from the top of the repository on the central host, unless it says otherwise.

- [Is everything all right?](#is-everything-all-right)
- [Backups](#backups)
- [Restoring](#restoring)
- [Upgrading](#upgrading)
- [Turning search on or off](#turning-search-on-or-off)
- [Disk](#disk)
- [When an eye or a worker is shut out](#when-an-eye-or-a-worker-is-shut-out)
- [Single sign-on](#single-sign-on)
- [Signing in with a directory](#signing-in-with-a-directory)
- [Computers from Active Directory](#computers-from-active-directory)
- [Confirming who you are](#confirming-who-you-are)
- [The log of changes](#the-log-of-changes)
- [Guest networks](#guest-networks)
- [Unknown DHCP servers](#unknown-dhcp-servers)
- [Eyes behind a slow line](#eyes-behind-a-slow-line)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Everything through one port](#everything-through-one-port)
- [Certificates](#certificates)
- [Security](#security)
- [What it leaves out](#what-it-leaves-out)

## Is everything all right?

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor
```

It looks at everything, says what needs attention and where to look, and changes nothing. It exits
with 1 if there's something, so a scheduled job can run it. In the first minutes after a start or a restore, it can
name things that are still on their way, such as `search` and `NATS guard`. Then ask it again.

| Line | What it's about | If it needs attention |
|---|---|---|
| `services` | Whether the central services have what they need | The line names what's missing. Look at that first. |
| `database` | Whether it answers, and how large it is | |
| `changes` | Whether the log of changes can be written. Without it, nobody can change anything in the web UI. | See [When it can't be written](#when-it-cant-be-written). |
| `outbox` | Messages that wait for NATS. More than a minute is too long. | Nothing is lost while they wait. Look at NATS, which may need a restart after [a full disk](#when-its-full). |
| `disk` | How full the disks with the database, NATS, the search index and screenshots are, how soon they'll be full, and what grows fastest | See [Disk](#disk). |
| `NATS` | Whether the message bus answers | Eyes keep what they find until it's back. |
| `NATS accounts` | Whether the NATS server keeps eyes and workers apart | Use the version of NATS that `deploy/compose/nats.yaml` names. With another one, a stolen eye may be able to stop the others. |
| `NATS guard` | Whether somebody looks for floods on the message bus. Before Panoptes is set up, there's no telling. | Look at the log of `nats-auth`. See [below](#when-an-eye-or-a-worker-is-shut-out). |
| `queue OBS` | What eyes have sent, for the role `ingest` | After an outage, a long queue is normal, as long as it gets shorter. |
| `queue IDX` | Devices whose entry in search is out of date. Without search, there's no such line. | The same |
| `queue EVT` | Events, for alerts | The same. They wait for 7 days. If the role `notifier` is away for longer than that, nobody is alerted to what's older: those events are only in the web UI then, under Monitor, Events. |
| `queue RESULTS` | What workers have found | The same |
| `search` | Whether the index has as many devices as the database | It says how to build it again. |
| `certificate` | When certificates expire | See [Certificates](#certificates). |
| `enrollment` | Whether eyes can get there to renew their access | An eye that can't is cut off within a day. |
| `NATS access` | The central services' own access, which the role `nats-auth` renews | Look at the log of `nats-auth`. |
| `eye` | Eyes that are silent, collect nothing, or go by old settings | Look at the log on the eye's host. |
| `directory` | Whether each [directory](#signing-in-with-a-directory) that people sign in with answers. Without one, there's no such line. | Edit and test it under Settings, Signing in. The owner can sign in with a password meanwhile. |
| `alerts` | Channels that alerts don't get through to | Test the channel in the web UI. |
| `network sign-ins` | Servers that reached a limit in the last 24 hours, so that records of [sign-ins](network-signins.md) were skipped. Without that, there's no such line. | Look under Settings, Network sign-ins. |
| `backup` | When the last backup was made. More than a week is too long. | If a nightly job should make them, look at what it says. See [Backups](#backups). |
| `vulnerabilities` | Data that's more than 3 days old, or from the future | If it's from the future, a clock was wrong: this machine's, or the one where a bundle was made. |

If `exec` itself fails, the container isn't running. Then this says more:

```sh
docker compose -f deploy/compose/compose.yaml ps --all
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

The doctor sees one container's side of things. It doesn't look at workers, or at anything on the
hosts of eyes.

## Backups

Give each installation its own backup directory. Check that the disk or share is mounted before the first run.
`--keep 14` keeps the 14 newest files named `panoptes-*Z.backup` there and deletes the rest, even if another
installation made them.

```sh
deploy/compose/backup.sh --to /mnt/backups --keep 14
```

This writes one encrypted file with the database, the settings, the secrets and the keys of the
message bus. Nothing has to stop for it.

**The first backup makes a key and shows it. Write it down, and keep it somewhere other than on this
host.** Without it, nobody can open your backups. `deploy/compose/backup.sh --show-key` shows it
again for as long as the installation is there.

Put the files on another machine: a backup on the same disk is lost together with the rest. To make
one every night, add a line like this to the crontab of a user who may use Docker:

```
30 2 * * * cd /home/you/panoptes && deploy/compose/backup.sh --to /mnt/backups --keep 14
```

After a successful backup to another filesystem, the script remembers the path. If that path later points
to the system disk or the disk with the installation, the script stops. It can't tell whether you've mounted
the right share. The doctor warns you after a week without a backup.

Not in a backup:

- the local record of deleted devices. A [restore](#restoring) on the same host uses the `deletions` volume for that.
- the search index, which is built again from the database
- screenshots, if workers take them. After restoring, a device has none until a worker has looked at
  it again. The text that was read from the current ones is in the backup, though, and it can be
  anything that was on a page.
- what's on its way through the message bus at that moment
- an eye's or a worker's own keys, which are on its host. If you lose that host, enroll it again.

## Restoring

On a new host, first do step 1 of [Installing Panoptes](install.md): get the source, the newest version. The images are
downloaded. If you need an older one, it has to be the version that the backup is from at least, and step 3 builds its images.
Don't run `setup.sh`. Then:

```sh
deploy/compose/restore.sh /mnt/backups/panoptes-20260131T023000Z.backup
```

It asks for the key. If the new host has another address, add `--address 192.0.2.20`. Eyes and
workers know the old address, so they all have to enroll again then. To avoid that, give the new
host the old address.

To go back to a backup on the host that's running, add `--replace`. **It deletes what's there now**,
screenshots included, except for the settings and secrets, which it moves to
`deploy/compose/replaced-...`. An eye or a worker on the same host stays.

Restore runs migrations and replays manual deletions before opening any service. Keep the Compose
deletions volume with this installation. If it is missing, recover it first. A new host without
that volume has no record of later deletions. If replay fails, keep the services stopped, correct
the reported problem and run the same restore again with `--replace`.

After that:

- Everything is as it was when the backup was made. What was found since then is lost.
- **Devices that somebody has deleted stay deleted**, even if they're in the backup, as long as it's the same host. So a
  restore there doesn't bring back what was deleted by mistake. To get such a device back, restore on another host. In an
  older backup, it can be one with a device that stays. Then it does come back, and stays until somebody deletes it again. Whoever
  deleted it was told that before. What was deleted together with a device that stays comes back too, and the page can't always
  say that beforehand.
- **A device that was only there after the backup, and was deleted since, can come back** if an eye still sends what it saw then. Eyes
  keep that for up to a week if they can't reach Panoptes.
- **Everybody has to sign in again.** Whoever was shut out or removed here since the backup isn't any more, and neither is their key
  revoked. So look through the users.
- **Old devices aren't deleted by themselves any more**, whatever the backup had. It doesn't know what you've tagged since, or whether
  you've turned that off. Look through Settings, Old devices, and [turn it on again](#deleting-devices).
- **If new network gear is read by itself, that pauses**, whatever the backup had. It doesn't know which networks you've
  made smaller since, which logins you've taken out, or what you've said to leave alone. Gear that's read already goes on. Look at the
  list of each network under Settings, Network gear, and press again.
- **No community string goes to new network gear by itself any more**, whatever the backup had. It doesn't know whether you've
  turned that off since. Gear that's read already goes on. If you still want it, turn it on again for each network under Settings,
  Network gear.
- **Panoptes sends no password to a directory for half an hour.** Nobody knows how many wrong ones that one has got since the
  backup. Tests of directories have to be made again. **The keys of people who sign in with a directory pause** until it has said
  that they're still there, also if it's down. So do those of people who have their role by a group at a provider of single sign-on, until they sign in the next time.
- Search is empty until its index is built again.
- Eyes and workers carry on by themselves. It can take up to 5 minutes until an eye has its settings
  again.
- **An eye or a worker that you've removed since the backup is back.** Remove it again. One that you've
  added since has to enroll again. The same goes for people, and for whoever gets alerts.
- **A key that you've revoked since the backup works again**: for lookups, for scripts, and for a server that reports
  [network sign-ins](network-signins.md). A server that you've deleted since is back too, with its records. So look through the
  keys under Settings. One that you've made since is gone, and whatever uses it needs a new one.
- **Network sign-ins from after the backup are missing**, because no server sends them again. The page of a device says so, and
  so does Settings, with the times.
- If it was the wrong backup, restore the right one: whatever is in that comes back by itself, eyes within an hour.
- **Every channel for alerts sends a message**, "Restored from a backup of … This channel works." If one
  doesn't arrive, look at that channel: its password may have changed since the backup. Alerts that were
  on their way at the time of the backup are sent once more.
- **On Matrix, the bot is the same one as before.** Nobody has to verify it again, and in the room
  everything looks as it always did. It only makes new keys for what it sends from now on, and messages
  from before stay readable. If you've given the bot a new access token since the backup, the old one is
  back, and the channel says that the homeserver doesn't accept it: put the new one into
  `deploy/compose/secrets/matrix_access_token` again. If you can't, sign in as the bot once more, and
  sign its new device with the recovery key that you've kept: `docker compose -f deploy/compose/compose.yaml
  exec panoptes /app matrix-setup`. That way it's still the same bot for everybody. Without the recovery
  key, `matrix-setup --new` gives it a new identity, and everybody has to verify it again.

If a worker ran on the central host, one starts on the new host too, but its keys aren't in the backup.
`restore.sh` says how it enrolls again. If it took screenshots on a system with AppArmor, such as Ubuntu, load
the [profile for the browser](install.md#9-add-a-worker) on the new host.

Try it once before you need it, on another machine and with `--address`. No eye goes there, so the
two don't get in each other's way. But whoever gets alerts hears from the copy as well: first that it was
restored, and a few minutes later that the eyes are offline. So tell them, and remove the copy when you're done.

## Upgrading

```sh
deploy/compose/upgrade.sh
```

It gets the newest version with its images, makes a backup, and starts the new version, which
brings the database up to date first. The images come from GitHub's registry if it has them for this very version, and each has to
say so itself. If not, or with `--build`, they're built here, which takes a few minutes and the plugin `docker buildx`. The old version runs until everything is ready, so Panoptes is
away for less than a minute. Eyes keep what they find meanwhile, and send it afterwards. For a
certain version, add its tag or commit. With a large database, the backup takes the longest: in our test, about a
minute for 800 MB. It goes on the same disk, unless you add `--to`.

If roles come from a directory's groups, the old version doesn't know about that. In the minutes that both run, it could let
somebody back in who's in none of the groups any more: as a viewer, and without their keys. The new one shuts them out again.

If anything goes wrong before the new version starts, the old one stays as it is.

**If you give the networks fixed addresses** in an override file, each needs a subnet of its own there, a new one too. Otherwise Docker picks
one, which can be where something of yours is. The central services have `data`, `search`, `bus`, `doors`, `central` and `internet`; `bus` and
`doors` are new since December 2026. NATS and enrollment moved from `central` to `doors`, so what an override says about their
addresses on `central` belongs to `doors` now. This shows what you'd get, and starts nothing:

```sh
docker compose -f deploy/compose/compose.yaml -f <your file> config
```

**The central services go first.** After that, upgrade the eyes and then the workers, one at a time
and in no hurry: those of the version before still work with the new central services. Don't upgrade
them first, because the central services may not understand them. [Installing Panoptes](install.md#later) has the commands under
"Upgrade".

Now and then, the central services can't hear eyes and workers of the version before. Then upgrade
them right after the central services. An eye's page says so, and the eye keeps what it finds until
then, as long as it has room. A worker's page says so too. What it finds gets lost, and is looked for
again later.

Don't skip far ahead with eyes: until there are releases, only the version before is tested.

**Fewer devices on the second day.** From the version on that goes by whom a router reaches, a device that only
routers know is gone after 24 hours without a sign. Before, it stayed for as long as a router remembered its address. So a
day after that upgrade, the number of devices can drop once. Nobody gets an alert about those. Each device's history has it. A device behind a router that leaves after that is news like any
other, for the first time. So there can be more alerts than before: up to 10 single ones per channel in five minutes, and then a digest.

If two routers list a device, it's only gone once neither has reached it for 24 hours, and one that doesn't say whom it reaches
speaks for the device until it forgets it. But if one of the two can't be read around the time when the other one forgets a quiet
device, the device can be shown as gone after an hour or a day although it's there, until the router that it uses can be read and
lists it again. The same goes if an eye was cut off for many hours and only then delivers what it had read from that router: then it can stay gone
until the router forgets it and lists it anew. If you replace that router with a new entry in the settings, and it doesn't say whom it reaches, the device can stay
gone for longer: until an eye sees it, or the new router forgets it and lists it anew.

**To return to the version before:**

```sh
deploy/compose/upgrade.sh --back
```

The data stays, with everything that's been found since. Only the search is away until its index is built
anew, which can take some minutes: the version before might show everybody what the new one keeps for
administrators there. With an OpenSearch of your own, `--back` asks you to stop Panoptes and delete the index yourself.
For the same reason, `upgrade.sh` refuses an older version that's asked for by its tag or commit if that one can't delete the index.

Some upgrades change the data in a way that
the version before can't use. `upgrade.sh` says so beforehand, and `--back` refuses then. The way
back is the backup that the upgrade made. What's been found since is lost, and so are all screenshots:

```sh
deploy/compose/upgrade.sh --back --restore
```

If you return in another way, the version before may not look for vulnerabilities any more, because it
leaves that to the newer one. The doctor says so, and what to run.

Old images stay on the disk. `docker image prune --all` and `docker builder prune` remove them. If you
return to the version before after that, `--back` gets its images again first, or builds them. That takes the internet.

### What to know about single versions

What somebody may notice after an upgrade, the newest first:

- **December 2026, virtual machines:** Machines with several network cards on Nutanix, oVirt or Incus that Panoptes polls can show
  up as two devices once after this version. If that happens, choose "It's the same as another one" on the page of either.

## Turning search on or off

Without its search index, Panoptes needs 3 GB less memory. That's what `setup.sh --no-search` is for when you
install it. Then there are no searches, and nothing that's made of them: reports, the overview of all
screenshots, downloads, rules for alerts, and tracked searches under Trends. Everything else works.

This turns search on. The index is built from what's in the database, within a few minutes:

```sh
deploy/compose/setup.sh --search
docker compose -f deploy/compose/compose.yaml up -d --wait
```

If `setup.sh` says that OpenSearch needs a higher `vm.max_map_count`, set that first: see [step
2](install.md#2-make-the-settings-and-secrets) of the installation.

This turns it off, and deletes the index:

```sh
deploy/compose/setup.sh --no-search
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml --profile search rm --stop --force opensearch
docker volume rm panoptes_opensearch
```

## Logos

Panoptes shows its own symbols for kinds of devices. It brings no logos of other companies, because most of those
don't allow it. If you may use some, put them into a folder, and its whole path into `deploy/compose/.env`:

```sh
PANOPTES_LOGOS_DIR='/srv/panoptes-logos'
```

**Whoever puts logos there answers for their use.**

There can be 4096. Each is a PNG file with up to 200 kB and 512 by 512 pixels, and square looks best. Its name says what it's for:

- **What a device runs:** `macos`, `ios`, `ipados`, `tvos`, `watchos`, `apple`, `windows`, `android`, `chrome-os`, `linux`,
  `debian`, `ubuntu`, `raspbian`, `fedora`, `proxmox`, `truenas-scale`, `openwrt`, `unifi`, `dsm`, `freebsd`, `pfsense`, `esxi`,
  `cisco-ios`, `ios-xe`, `nx-os`, `junos`, `routeros`, `fortios` and so on. All of them are in
  [systems.go](../internal/classify/systems.go).
- **Who made it:** the name that its page has under "Made by", in small letters, with a dash for anything else:
  `ubiquiti.png`, `raspberry-pi.png`.

The folder is looked through at start. The first command is for a new path, and the second for new files:

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml restart panoptes
```

The log says how many it read, and why it left one out.

The system's comes first, then the maker's, and then that of the family that the system belongs to, such as `linux` for
Debian. If nothing that's certain has one, a device gets the logo of who probably made it, or of what it probably runs. The words
next to it say "probably" then.

## Disk

Most of it is the database. These are estimates from a simulated company whose eyes listen, sweep every
30 minutes and read the switches, with the default settings:

| | 500 devices | 5,000 devices |
|---|---|---|
| Raw evidence and records of sweeps, which stay for weeks | 0.5 GB | up to 5 GB |
| History and events, after one year | 1.1 GB | 11 GB |
| The same after two years, which is how long they stay | 2.2 GB | 21 GB |
| The search index | less than 0.1 GB | less than 0.1 GB, and twice that while it's rebuilt |
| **Together, after one year** | **about 2 GB** | **about 16 GB** |
| **Together, after two years, and from then on** | **about 3 GB** | **about 26 GB** |

How sure that is: one workday was simulated and measured with each number of devices, and then
multiplied, with every day as a workday. At 500 devices, the history of addresses is a tenth of what it
was at 5,000, and wasn't measured by itself. The index was measured with 5,000 made-up devices with 5
services each.

What adds up over the years is mostly phones that come and go. The company with 5,000 devices has 1,000
of them, and each connects several times a day. A network of servers needs far less, and one with many
guests more. The doctor shows how large the database really is.

On top of that:

- up to 1 GB for Postgres' own log, and up to 100 MB of logs for each container
- the images, and what's left over from building them. `docker system df` shows how much that is.
- up to 2 GB for the public data about vulnerabilities, if you use it. It adds about 100 MB to each
  backup.
- screenshots, if workers take them: plan with 3 MB for each device that has web pages. That comes
  from the limits in the program, and not from measurements.
- the daily numbers of the trends: less than 0.1 GB, and up to 4 MB in two years for each search that
  you track there. That's worked out from how they're stored, and not measured.
- who signs in to the network, if a [Windows server](network-signins.md) sends that: about 0.5 GB for 5,000 devices once each account
  has its last 150 days. The days alone took 0.42 GB, measured with 1.1 million made-up ones.
- the history of what workers find, which wasn't measured
- up to 10 GB for the message bus, but only while something is down and messages pile up

So for 500 devices, 20 GB free is comfortable, and for 5,000 devices 100 GB. Backups come on top, if
you keep them on the same disk.

Panoptes cleans up by itself:

| What | How long it stays |
|---|---|
| Raw evidence: who was seen where, and when | 14 days |
| Records of each sweep and each reading of a switch | 14 to 45 days, because they're deleted by the month |
| On which days each device was there | 90 days |
| [Who signed in](network-signins.md) on each device to the network | the last 150 days with a sign-in for each account, for as long as the device is there. Refused computer names and computers' own accounts: 90 days. See [whose a device is](whose-devices.md) |
| When eyes were offline, or lost what they saw | 97 days, so that a day without an eye never looks like one without the device |
| Events, and the history of addresses, names, services and places | 2 years. Set `PANOPTES_HISTORY_KEPT`. |
| The list of sent alerts | 90 days. Set `PANOPTES_ALERTS_KEPT_DAYS`. |
| The daily numbers of the trends | 2 years. Set `PANOPTES_TRENDS_KEPT_DAYS`. |
| Old settings of eyes | the newest 10 of each eye |
| Devices | for good, unless you [turn on](#deleting-devices) that they can be deleted. One that nobody has seen for 90 days is hidden, or for 30 if it makes up its MAC address. It comes back with its history when it's seen again |

`panoptes old-devices` says which devices nobody has seen for so long that they could be deleted, and how many
rows of which table that would be: `docker compose -f deploy/compose/compose.yaml exec panoptes /app old-devices`.
With `--in 4380h`, it says what it would be in half a year. It only counts, and deletes nothing.

**What's old is judged by the last day without doubt about the clock.** If the host's clock jumps ahead, years can seem to be over. So
Panoptes looks at the date each day. If days are missing, or the date goes back, that day stays where it is for now:

| | Until when |
|---|---|
| More than 2 days are missing within 30, as after a while without Panoptes | until it has been running on 8 days again |
| More than 60 are missing, or it's a day before that one | until somebody says that the date is right |
| It's new, or was upgraded to the version that brought this | until it has been running on 8 days. Nothing old is deleted before. If it doesn't seem to have been running lately, somebody has to say that the date is right |

**If it takes somebody, you get a message** through every channel, and another one each week, with how much room there is on the disk. An
administrator can say it under Settings, Old devices, too. It asks for today's date: look at a phone or another clock. The other dates are in UTC, which can be a day before or after yours.

So a clock that's up to 60 days ahead has to be set right within those 8 days. If somebody confirms a wrong date, history that's still wanted is
deleted. This applies to history, evidence, what eyes and switches have reported, sign-ins, and old devices that are hidden or deleted. **Alerts, the numbers of the trends and records of scans go
by the host's clock.**

`docker compose -f deploy/compose/compose.yaml exec panoptes /app clock` says what date the database has, and by which one it judges. The doctor's line `clock`
does too, with what's missing. With `--today 2026-12-24`, you confirm the date. Look it up on something else than this host. If the host has another one, nothing is confirmed.

A version from before this doesn't look at the clock. If you go back to one with `upgrade.sh --back` and keep the data, **nothing old is deleted
while it runs**, and the disk fills up. Fewer days in `PANOPTES_HISTORY_KEPT` don't help then. Going on to the newer version does.

**You're told before it's full.** Panoptes measures its disks every hour. It writes to the event log,
and to the channels that also hear of silent eyes:

| | When | |
|---|---|---|
| A disk is filling up | Less than 20% is free, or it will be full within 14 days | once |
| Urgent | Less than 10% is free, or it will be full within 3 days | once |
| There's room again | At least 22% is free, and it lasts 16 days or more | once |

How soon is a guess from the last 3 days, and there's none in the first 24 hours. The alert also says
what grows fastest, and names eyes that send far more than eyes usually do. If you don't know why one
does, somebody else may have its keys: revoke it under Settings, Eyes.

**When the disk is filling up:**

1. See what takes the space: `docker system df -v`, and the line `database` of the doctor.
2. `docker builder prune` removes what's left over from building images, which is often the most.
3. Keep less history: put `PANOPTES_HISTORY_KEPT='4380h'` for half a year into
   `deploy/compose/.env`, and run `docker compose -f deploy/compose/compose.yaml up -d`. **What's
   older is deleted for good**, a month at a time, within a day.

### Deleting devices

**It's off until you turn it on**, and there are two switches. With the first one, an administrator can delete a
device on its page. With the second one, Panoptes deletes devices by itself that nobody has seen for 800 days, or for 450 if
their MAC address is randomized:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c \
  "INSERT INTO deletion_settings (org_id, by_hand, by_age, set_at) SELECT org_id, true, false, now() FROM organizations
   ON CONFLICT (org_id) DO UPDATE SET by_hand = EXCLUDED.by_hand, by_age = EXCLUDED.by_age, set_at = now()"
```

This sets both switches, even if they were already set. It turns on manual deletion and turns off automatic deletion.
Use `true, true` for both, or `false, true` for automatic deletion alone. While automatic deletion is off, Panoptes
deletes no devices by age and creates no new notices. A daily report that was due waits until you turn it back on.

**Check your alert channels before turning it on.** Choose an enabled channel for “Eye offline” alerts at all sites.
Panoptes sends a message a week before the first devices go, and another for each day on which any went. The week counts
even if nobody receives the message. Settings > Old devices shows when the first devices can go and what holds them up.
Turning deletion back on, shortening the wait or going a month without a deletion starts another week of notice.
If the date is in doubt, Panoptes waits until it knows the date before giving a new notice and starting the week.

Each hourly run tries up to 500 devices per organization, starting with those last seen longest ago. Panoptes checks
each device again before deleting it. After a minute, it finishes the current device and stops. To stop it yourself,
even in the middle of a run, use the following command.

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c \
  "UPDATE deletion_settings SET by_age = false, set_at = now()"
```

**Check how many days already count.** With the defaults and no recorded days, nothing goes for the first 450 days.
Days already recorded while automatic deletion was off still count. A day counts only if every eye at the site checked in during at least six hours of that UTC day and an eye completed a sweep or a switch
or router reading that covered the device's last network. A skipped address doesn't count. Without a known site and network, the device
stays. A silent eye pauses the count at its site until it returns or you revoke it. If a device moves to a network
that no eye watches, it can still look absent while the days count at its last known network.

`kept_days` and `randomized_days` in the same table say after how many days. They begin with 800 and 450, because much of what people have
goes by the year: a cabin, a course, the yearly accounts. In a network with many strangers, 180 for `randomized_days` is better, for their
sake. They can't be less than 180 and 90. For randomized addresses, the shorter of the two periods applies.
A device also has to have been hidden for at least seven days.

**Settings > Old devices** shows what would go today, in a year and in three years, even when automatic deletion is off.
It counts only devices that are absent now, assuming none return and the eyes keep watching. The forecast includes
all eligible devices, even if deleting them would take several runs. Viewing it changes nothing.

The ones that are as old and would stay include devices named in the network settings, switches with other devices
plugged into them and devices with alerts. A device also stays if somebody has given it a name, notes, tags or a type,
marked it as known, merged it or set it up differently.

- **What's deleted is gone for good**, with its history. Only a backup still has it, and see
  [Restoring](#restoring) for what that takes.
- A device that's still there comes back as a new one when it's seen again.
- Panoptes notes down that something was deleted, and the application can't remove that note. It proves that something was
  deleted, but not by whom: somebody who has taken over the application can claim to be anybody.
- Messages that were sent still name the device, and so do older entries in the log of changes. Digests do for up to 90 days.

### When it's full

Make room first, as above. Then look whether everything goes on:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor
```

| | What it does | Once there's room again |
|---|---|---|
| Screenshots | With less than 1 GB free, no new ones are kept. Whatever else workers find is, and older screenshots stay. The log of `panoptes` or `enrollment` says so. | goes on by itself, with the next look at each device |
| OpenSearch | From 95% on, it refuses changes. Search still works, but gets out of date. | catches up by itself, once less than 90% of the disk is in use |
| Postgres | Stores only what fits into the space that it has already, and soon nothing. If it can't write its own journal, it crashes and can't start, and the web UI doesn't work at all. | goes on by itself, within a minute or so |
| NATS | Stores nothing more of the kind that it had no room for, such as what eyes find. `docker compose -f deploy/compose/compose.yaml ps` calls it unhealthy. | **needs a restart** |

**Nothing in the web UI makes room.** As long as Postgres runs, whoever is signed in can still read and
search. Signing in, every change and `owner-password` fail sooner or later, with a message that the disk is
full. Deleting things there wouldn't help: Postgres keeps the space to use it again.

**NATS stays that way when there's room again, until it's restarted.** Its health check does that by
itself within ten minutes of having 1 GB free, and not before, because it wouldn't help. To do it now:

```sh
docker compose -f deploy/compose/compose.yaml restart nats
```

If you run Panoptes without these Compose files, always restart it yourself. Don't rely on the doctor for
that: when only what eyes send has stopped being stored, and there's room again, it can't see it.

What had been stored was still there when we filled small disks to try this. What's new waits where it
is: eyes keep what they find for up to 7 days or 512 MB, and then drop the oldest. Events, and with them
alerts, wait in the database. But while the disk is full, **you may get no alerts at all**, so take the
urgent one seriously.

## When an eye or a worker is shut out

An eye runs on a host that somebody could take over, and then send so much that the message bus can't
keep up. So the role `nats-auth` looks every few seconds how much each eye and each worker sends, and
steps in at 50,000 messages or 60 MB a second. An honest eye keeps itself to 5,000 messages and 20 MB,
even if it has a day to catch up on, and an honest worker sends far less than that.

1. The first time, it's only cut off, and can come straight back.
2. If it does that again within 5 minutes, or for the third time within an hour, it's **shut out for 15
   minutes**. You get an urgent alert with its name, and its page says so under Settings.
3. After that, it's let in again by itself.

Heartbeats, by which an eye says that it's there, have a limit of their own: 200 in a minute. An honest eye
sends 2, and no more than 30 when something keeps changing. Whoever sends more than 200, for 10 seconds or
longer, is shut out the first time already. An eye that only keeps crashing and starting again doesn't get
there.

Whoever logs in to the message bus under another name than its own is shut out the first time as well, even
if it sends nothing. No honest eye or worker does that. The alert says so then.

An eye that's shut out goes on collecting, and sends all of it later.

**What to do:** find out why it did that. An honest one never sends that much, or under another name, so
either somebody else uses its host or its keys, or there's a mistake in Panoptes.

- If you can't rule out the first, revoke it under Settings, Eyes or Settings, Workers. Set its host up
  from scratch, and let it back in with a new token.
- If you can, please report it, with the log of `nats-auth` and the eye's own.

The log of `nats-auth` names it by its key. `no eye or worker has the key` in there means that somebody
made up an eye, which takes the keys that the enrollment endpoint signs with. Change those then: see
[the decision about the message bus](decisions/20261222-nats-auth-identities.md).

**If you're told that nobody looks for floods,** everything goes on, but nothing would stop one. It
starts again by itself after most kinds of trouble, so if it doesn't, `nats-auth` isn't running or can't
get to NATS or the database:

```sh
docker compose -f deploy/compose/compose.yaml ps nats-auth
docker compose -f deploy/compose/compose.yaml logs --tail 50 nats-auth
```

You're told again when it's back.

## Single sign-on

People can sign in with their account at Entra ID, Google, Keycloak or another provider that speaks OpenID Connect. You set it up under Settings, Signing in.
**[Signing in with the account from work](single-sign-on.md)** goes through it step by step, and says how to get in if the provider is down.

What it takes on this host:

- **`PANOPTES_PUBLIC_URL`** in `deploy/compose/.env`, if people don't open Panoptes at the address that `setup.sh` was given. The provider sends them back there.
- **A certificate from your own authority:** if the provider has one, put that authority's certificate into `deploy/compose/secrets/extra_ca`.
- **`PANOPTES_NOTIFIER_ALLOW`**, if the provider runs on this very host. Panoptes doesn't connect to its own host otherwise.
- **A direct way out** to the provider on port 443. Panoptes doesn't use a proxy.

Then run `docker compose -f deploy/compose/compose.yaml up -d`.

## Signing in with a directory

People can sign in with the name and password that they have in **Active Directory, OpenLDAP or FreeIPA**. Passwords of
Panoptes' own go on working next to it, and the owner always has one. It's tested with Samba as a domain and with
OpenLDAP; a real Active Directory and FreeIPA are untested so far.

1. In the directory, make an account for Panoptes that may only read: who's there, what they're called, whether they're
   disabled, and when their password was changed. Don't use an administrator's.
2. Under **Settings > Signing in**, add the directory: its servers, that account, and below where people are. The connection is always
   encrypted, on port 636, or on 389 with StartTLS. If the servers' certificates are from an authority of your own, paste
   that one's certificate.
3. **Test it,** and sign in with your own account while you do. Each step says what's wrong and what to do about it.
4. **Turn it on.** It's on the sign-in page then.

**Somebody who comes for the first time waits,** as with single sign-on, until an administrator gives them a role under
Settings, People. Whoever has an account here already can switch under Settings, Your account.

**Roles by group:** a draft can say which groups give which role. Whoever is in one comes in without waiting, and has the highest
role that their groups give, also through groups in groups (up to five levels in OpenLDAP and FreeIPA). The test finds each group and
says which role you would have.

- A group is known by its permanent ID. One that was deleted and made again under the same name is another one.
- **Administrator** has to be allowed for each group: whoever manages it, or a group inside it, then decides who runs Panoptes. A
  group that nearly everybody is in, such as Domain Users, can't make administrators.
- More rights come with the next sign-in. Fewer come without one, after two answers in a row, within about half an hour. Whoever is in none
  of the groups any more is out then. **If somebody isn't an administrator any more, their keys pause** until they are one again.
- If you give somebody a role under Settings, People, it stays, whichever groups they're in. That goes for everybody who's here before
  you choose groups, too. **By group** in the same place leaves it to their groups, and says before which role these give.
- If you take out a group that makes administrators, whoever is one by that becomes a viewer right away. If you take all groups
  out, all others keep the roles that they have, and whoever is out stays out until an administrator enables them. The page says how many people these are before you turn it on.
- In Active Directory, the service account has to be able to read `tokenGroups`: the group Windows Authorization Access Group gives that. The groups
  have to be in the domain that the directory is for. In a forest with several domains, use servers that are a Global Catalog, or
  universal groups can be missing.
- In OpenLDAP and FreeIPA, it has to see who's in each of the groups that you choose (`member`). In FreeIPA, a group that hides them looks
  empty, and then its people lose the role. If one of them is gone or not to be seen,
  or empty in OpenLDAP, nobody loses or gains anything, and the page says since when: take that group out then. `posixGroup` and `groupOfUniqueNames` don't
  work.

**When somebody leaves:** Panoptes asks the directory every 15 minutes about everybody who has a session or a key.
Whoever is disabled there, has expired or is gone is out after two answers in a row, so within about half an hour. Their
sessions end, and **their keys and enrollment tokens pause**: a program that uses one gets nothing meanwhile. They come back by
signing in, once the directory lets them. To keep somebody out for good, disable them here too.
Removing them here doesn't do that: whoever the directory still lets in comes back as somebody new.

**If somebody's password is changed in the directory,** or an administrator there has them choose another one, their sessions
here end with the next question.

**If you turn the directory off,** nobody asks it any more who has left, so keys go on for good unless you have them pause in the same step.

**If you give somebody a password instead of the directory,** or enable somebody who isn't linked to one, keys and
tokens of theirs that pause go on working. The page says how many before you do it. The command `owner-password` revokes those that
pause, and says how many: whoever needs it may be cleaning up after a break-in.

**If the directory can't be asked, nobody is thrown out,** and whoever leaves meanwhile isn't noticed. The page says since
when, and so does the line `directory` of the doctor. Nobody can sign in through it either, but the owner can, with a password.

**Wrong passwords:** a directory locks an account after some, for everything that the person uses it for. So Panoptes stops
after three for an account, until there was none for 31 minutes. The test compares that with the domain's own limits.
Rules for single people can be stricter, and the test may not see those: allow fewer then. Two things can't be helped:

- Other programs' wrong passwords count in the directory as well. So nobody can promise that an account is never locked.
- A stranger who goes on trying can keep somebody from signing in here, and from confirming a change, for as long as they go on.
  Whoever is signed in stays so.

**Also good to know:**

- People are known by the directory's permanent ID. Somebody who's renamed there stays the same person here, and whoever
  gets an old name is a stranger.
- **The group Protected Users** of Active Directory probably can't sign in like this. Domain administrators are often in it. They need
  single sign-on, or a password here.
- **An expired password is no way in,** also where the directory itself still takes it: FreeIPA does, unless its policy has a
  grace limit. The service account has to be able to read `krbPasswordExpiration` for that, which it can by default.
- A directory asks for no second factor. Single sign-on can.
- If the service account's password is changed in the directory, nobody can sign in until you've entered the new one: edit
  the directory, test it and turn it on. Panoptes sends the old one once, and then waits, so that the account isn't locked.
  Tests of a draft always leave one try for people who sign in. If only one is allowed, turn the directory off while you test.
  An answer that gets lost doesn't count as wrong, so while a directory loses its answers, more tries than the limit can reach it.
- Each domain of a forest is a directory of its own here.
- If you go back to the version before with `upgrade.sh --back`, keys that pause stay so, and nothing there says why. They can go
  on once you've upgraded again.

## Computers from Active Directory

Under **Settings > Directory computers**, Panoptes can read the list of computer accounts from Active Directory once a day,
including computers that are switched off. It only reads and changes nothing in the directory.

- **One account for both:** if Active Directory is already set up under Settings, Signing in, Panoptes takes its servers and its
  login, and there's nothing else to enter. When its password changes, change it under Signing in, and it counts for both. If the
  directory refuses it, neither sends it again for a while, so that the account isn't locked.
- **If people sign in some other way by now:** the directory can be turned off under Signing in, and its login still reads computers.
  If its password changes then, untick "Reuse its login as well" and enter the login there. Only deleting it under Signing in ends
  the reading.
- **An account of its own:** untick "Reuse its login as well". An ordinary domain account with no extra rights is enough. It can
  read most of the directory; Panoptes asks only for computer entries and never requests passwords, LAPS attributes, groups or
  people. Take away its right to add computers to the domain (a default domain account can otherwise join up to ten machines).
  A wrong password there never uses up the last try of the people who sign in.
- **When it can't be read:** Panoptes tries again every hour. The list stays as it was.
- **Wrong passwords:** Panoptes never sends a password by itself while the directory could still be counting: not if this account, or one that
  could be the same, was refused within a day, nor within half an hour of a try whose answer never came. To have one tried at once, press
  Edit and save. That counts too, up to the number of wrong passwords that's set under Signing in for the same directory.
- **Base:** leave "Where computers are" empty to read the whole domain (`defaultNamingContext`), or enter an organizational
  unit to limit what's read.
- **What the list says:** the Windows release comes from the build number. Active Directory writes down the last sign-in only now and then,
  so it can be up to 14 days behind.
- **When many disappear at once:** a computer is marked gone after two complete daily reads without it. If more than 20 %
  and at least 10 computers are missing at once, nothing is marked gone at first; they only count as gone if three complete
  daily reads in a row say the same. If they're back in between, nothing changes.

## Confirming who you are

Some changes last for longer than a session: a new account, a new password for somebody, or more rights, a
token for an eye or a worker, a key for lookups or scripts, a server that reports [network sign-ins](network-signins.md), another eye for a switch, which gets its login, where
alerts go, allowing pictures of screens or cameras, linking your own account to a provider, how people sign in, a directory that computers are read
from, deleting a device,
a login for network gear and where it may go, and deciding which device has a switch's address. For these, it isn't enough to be signed in, because a session can be stolen or left open.
If you haven't signed in within the last ten minutes, the page asks for your password first. Nobody is
exempt, not even the owner. Whatever only takes something away, such as shutting somebody out, doesn't ask, with
two exceptions that can't be undone: deleting a server that reports sign-ins or leases, with all that it reported, and removing a user.
It counts for the browser that you've done it in, and for no other one.

Whoever signs in with a directory enters their password from there. Whoever signs in through a provider does that again there. If the page then says that the provider doesn't
show that you've just signed in, trying again doesn't help. The output of `panoptes` says which it is:

- **It doesn't say when you signed in.** Have the provider put `auth_time` into its ID tokens.
- **It let you through without asking.** It ignores `prompt=login` and `max_age`. Some can be told not to.
- **One of the clocks is wrong,** the provider's or this host's.

**Google never can.** Whoever signs in with it can't do any of the things above. If the provider can't do it, these administrators need a password here: the owner, who always has one,
removes their link on the page with the users.

Wrong passwords, and somebody else who signs in there, are in the log of changes. If you see one that wasn't
you, somebody may have a session of yours: **Sign out everywhere,** under Settings, Your account, ends all of them,
without asking for anything. Then sign in again, and change your password. Both work however busy somebody
else is with your account.

## The log of changes

Panoptes writes down who changed what, who signed in or tried to, who exported something, and what was
done with its commands on this host. It's in the table `audit_log`, for two years, and Panoptes itself can't
change or shorten it. Passwords, logins of network gear and long texts aren't in it, and neither is what somebody
typed who couldn't sign in. Lookups by programs have a log of their own.

If the owner can't sign in any more, or somebody else is to be the owner, this asks for a new password:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password --user NAME
```

### When it can't be written

**Nothing is changed that can't be written down.** If the disk is full, [make room](#when-its-full): then
nothing else can be stored either. If only the log has a problem, because a restore went wrong, say:

| | |
|---|---|
| Reading and searching | works |
| Signing in | works. That's only in the output of `panoptes` then: `logs panoptes`. |
| `owner-password`, on this host | works, and says that it isn't in the log |
| Every change in the web UI, what it asks eyes to do, and exports | refused, with a message that says why |
| `netdisco-import` | changes nothing |
| Eyes, workers, alerts, and lookups by programs | go on as always |

There's no way around it in the web UI, so that nobody can switch the log off to do something unseen. The
line `changes` of the doctor says what's wrong. These put back what the log needs, and it doesn't hurt to
run both:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes \
  -c 'GRANT SELECT, INSERT ON audit_log TO panoptes_app' \
  -c 'CREATE TABLE IF NOT EXISTS audit_log_default PARTITION OF audit_log DEFAULT'
```

A month without a partition of its own is no problem: its entries go into `audit_log_default`.

## Guest networks

In **Settings → Visitors**, choose **Mark a network**. Select the address space and enter the
guest network. Check the devices listed before saving. Mark the gateway and any equipment
that belongs there as known. If a switch reports guests, include their VLANs.

Panoptes checks past sightings when you save. Devices seen only on guest networks are
left out of ordinary searches and new device alerts. Scanning and name lookups are off
unless you turn them on. A visitor normally leaves the lists a day after its last sighting.
A visitor seen on an ordinary network is announced as a new device.

To correct a mistake, edit the VLANs or remove the mark. Panoptes checks the devices again.
The correction itself sends no announcement.

## Unknown DHCP servers

A DHCP server gives devices their addresses, and tells them where to send their traffic. So a wrong one is
an urgent alert: "Unknown DHCP server". Every interface of an eye has a list of the servers that belong there:

- **At first, everyone who's heard gets on the list by itself,** and nobody is alerted. That ends once one of them
  has been heard five times, or as soon as somebody adds one by hand. So on a new network, add the right one
  yourself, and look whether another one is on the list already.
- **After that, any other is an alert,** once a day for as long as it's there. Find out whose it is. If it belongs
  there, press **This server belongs here**, on the event under **Monitor > Events** or under **Settings > DHCP
  servers**. That takes an editor or an administrator, and it's in the log of changes.
- **Before you set up another server,** add it under **Settings > DHCP servers**. Then there's no alert at all.
  A DHCPv6 server goes by its DUID, which its own settings show.
- **If a server that doesn't belong there got on the list at first,** take it off. It doesn't get back by itself.
- **"A device there seems to make up DHCP servers":** a client's message names the server that it means, so one device can name
  any number. At most 5 new ones a day count from the same device, and 20 on an interface. The page says how
  often there was no room for another one. Find out who sends them, because a real one could be missing meanwhile.

A list without any server never alerts, so don't take the last one off.

## Two switches or routers that share an address

Some pairs have an address in common, and whichever of the two is on duty answers there. That's so with keepalived, and
with pairs of firewalls such as FortiGate, Cisco ASA, Palo Alto and Juniper SRX. Read each box at its own address, and
not at the one that they share. Otherwise, the readings come from one box now and from the other one later, and Panoptes
reports that two devices are using the address.

## Eyes behind a slow line

What counts is the upload at the eye's site: nearly everything goes from the eye to the central host.
**1 Mbit/s is comfortable, and 128 kbit/s is the least that we've tried.** Below that, times run out, and
the same things are sent again and again.

In everyday use, an eye needs very little:

| | |
|---|---|
| 500 devices and 12 switches | about 35 MB a day |
| 1,000 devices and 26 switches, in the busiest hour | 4.4 MB, or 10 kbit/s on average |

These are the messages alone. What the connection adds roughly doubles it.

**The exception is an eye that reads many switches in a large network,** because each of them lists every
address that it knows. With 125 switches and 5,000 devices, that's about 270 kbit/s all the time.

**After an outage,** the eye sends what it has kept, for up to 7 days or 512 MB. For one day without a
connection, at 500 devices, that takes about:

| Upload | Time |
|---|---|
| 10 Mbit/s | 10 minutes |
| 2 Mbit/s | 15 minutes |
| 1 Mbit/s | 20 minutes |
| 0.25 Mbit/s | 50 minutes |

It fills the line meanwhile, but the eye still shows as online. If others need the line too, limit the
eye's port 4222 in your router.

- **Enrolling another eye or a worker** can fail while the line is that full, at 0.25 Mbit/s and less. Try
  again when the eye has caught up. Renewing an eye's access has 16 hours for its tries.
- **A worker** pauses its scans when it can't find out in time what's excluded. That can also happen on a
  full line, and it goes on by itself. A large screenshot takes up to a minute at 128 kbit/s.

How sure that is: the sizes are from a simulated workday, and the times from a line that we slowed down, with
200 ms there and back, partly with 1% of the packets lost. The numbers for 125 switches are calculated.

## Behind a reverse proxy

If people reach the web UI through a reverse proxy, such as an ingress, every connection comes from the proxy. **Without
`PANOPTES_API_PROXIES`, Panoptes takes everybody for the same person:** whoever enters too many wrong passwords locks everyone out for a while,
and the logs have the proxy's address and not that of somebody's computer.

- **`PANOPTES_API_PROXIES`** has the networks that the proxies connect from, as Panoptes sees them, separated by commas:
  `192.0.2.0/24`, or `192.0.2.7/32` for a single address. Only from there does Panoptes believe the header `X-Forwarded-For`. If there are several
  proxies in a row, enter all of them. Panoptes doesn't start with `0.0.0.0/0` or `::/0`, because then anybody could claim to be somebody else.
- **The proxy has to add the address of whoever connects to it to `X-Forwarded-For`,** or replace the header with that address.
- **The proxy has to keep the `Host` header.** Otherwise, some browsers' requests look as if another page had sent them, and are refused.
- **`PANOPTES_PUBLIC_URL`** has to be the address where people open Panoptes, for links in alerts and for single sign-on.
- **Between the proxy and Panoptes, there can be HTTPS or HTTP.** With `PANOPTES_API_TLS_CERT` and `PANOPTES_API_TLS_KEY`, it's HTTPS, as in
  `deploy/compose`. If you leave out both, it's plain HTTP. People need HTTPS to the proxy in any case, or their browser doesn't keep them signed in.
- **Let only the proxy reach the web UI's port then.** Over plain HTTP, passwords could be read on the way. And whoever else is in one of
  the networks above could claim to be somebody else.
- **If the proxy's traffic is translated on the way (NAT),** enter the address that Panoptes sees. Everything else behind that translation comes
  from the same address, so it could claim to be somebody else as well.

**To see whether it works,** change something small and look at the [log of changes](#the-log-of-changes): it has to show your computer's address.
If it shows the proxy's, that address isn't in the setting yet. If it's another one that's the same for everybody, there's one more proxy or
address translation in between.

This is only for the web UI and its API. Eyes and workers have ports of their own. They can go through the same proxy, but it must not end TLS for
them: see [Everything through one port](#everything-through-one-port).

## Everything through one port

Eyes and workers usually need two ports of the central host, 8444 to enroll and 4222 for the message bus. Behind an ingress or another reverse
proxy, port 443 is enough for these and for the web UI. **The proxy tells them apart by the name that a connection asks for when TLS begins,** so each
needs one of its own. All three point to the proxy:

| Name, for example | Goes to | Who ends TLS |
|---|---|---|
| `panoptes.example.com` | the web UI, port 8443 | the proxy |
| `enroll.panoptes.example.com` | enrollment, port 8444 | Panoptes |
| `bus.panoptes.example.com` | NATS, port 4222 | Panoptes |

**The proxy must pass the last two on as they are, without ending TLS.** Eyes and workers only trust the certificate authority of your installation, so
they refuse any other certificate, and nobody in between can read what they send.

1. **Put the names into the certificates.** List all the names that you use, also those from before:

   ```sh
   deploy/compose/setup.sh --name panoptes.example.com --name enroll.panoptes.example.com --name bus.panoptes.example.com
   ```

2. **Tell Panoptes where eyes and workers find it,** in `deploy/compose/.env`. The port has to be there for the bus, also if it's 443:

   ```sh
   PANOPTES_ENROLL_URL='https://enroll.panoptes.example.com'
   PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443'
   ```

3. **For the web UI, follow [Behind a reverse proxy](#behind-a-reverse-proxy),** so that Panoptes knows who is who.
4. **Set up the proxy** as shown below, and start the central services again:
   `docker compose -f deploy/compose/compose.yaml up -d --force-recreate`

**With eyes or workers from before,** keep ports 8444 and 4222 open for now:

- Older versions can't connect to the bus through a proxy like this. Until you've upgraded all of them, list both ways, and each takes the one that
  works: `PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443,tls://192.0.2.10:4222'`.
- Where the bus is, they learn by themselves within a day. Where to renew their access, they only know from when they enrolled. To change that,
  enroll them again: **Give it new keys** next to each shows the commands.

**On a host with [hostguard](install.md),** enter the proxy's address in `/etc/panoptes/hostguard.toml`, with port 443 for both `nats` and
`agent_endpoint`. The worker can then open connections to the web UI as well, because that's the same address and port.

**If you run a NATS server with a configuration of your own,** its section `tls` needs `handshake_first: "200ms"`, as in
`deploy/compose/nats/nats-server.conf`. Without it, the server speaks first, in the clear. The proxy waits for a name meanwhile, and nobody gets
through. An eye's log then says that it can't connect to NATS.

**Traefik in Kubernetes:** the web UI gets an ordinary `Ingress`. The other two get this:

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRouteTCP
metadata:
  name: panoptes-eyes
spec:
  entryPoints: [websecure]
  routes:
    - match: HostSNI(`enroll.panoptes.example.com`)
      services: [{name: panoptes-enrollment, port: 8443}]
    - match: HostSNI(`bus.panoptes.example.com`)
      services: [{name: panoptes-nats, port: 4222}]
  tls:
    passthrough: true
```

**nginx,** with its modules `stream` and `stream_ssl_preread`:

```nginx
stream {
  map $ssl_preread_server_name $goes_to {
    enroll.panoptes.example.com  127.0.0.1:9002;
    bus.panoptes.example.com     127.0.0.1:9003;
    default                      127.0.0.1:9001;  # the web UI, below
  }
  server {
    listen 443;
    ssl_preread on;
    proxy_protocol on;  # so that the web UI's part knows who it is
    proxy_pass $goes_to;
  }
  server { listen 127.0.0.1:9002 proxy_protocol; proxy_pass 192.0.2.10:8444; }
  server { listen 127.0.0.1:9003 proxy_protocol; proxy_pass 192.0.2.10:4222; }
}
http {
  server {
    listen 127.0.0.1:9001 ssl proxy_protocol;
    server_name panoptes.example.com;
    ssl_certificate     /etc/nginx/panoptes.crt;
    ssl_certificate_key /etc/nginx/panoptes.key;
    location / {
      proxy_pass https://192.0.2.10:8443;
      proxy_set_header Host $http_host;
      proxy_set_header X-Forwarded-For $proxy_protocol_addr;
    }
  }
}
```

An eye or a worker sends something at least every 20 seconds, so a proxy that closes idle connections after a minute doesn't cut them off. If the
proxy restarts, they connect again by themselves. An eye keeps what it finds until then.

## Certificates

`setup.sh` makes a private certificate authority and three certificates, for the web UI, for NATS
and for the enrollment endpoint. All of them are good for 10 years. The doctor warns 30 days
before one expires. In that time, this replaces it:

```sh
deploy/compose/setup.sh
docker compose -f deploy/compose/compose.yaml up -d --force-recreate
```

`setup.sh` doesn't replace the authority itself. Eyes and workers trust only that one, so with a new
one they all have to enroll again: move `deploy/compose/secrets/ca` away, and run the two commands
above.

## Security

**Alerts can go to anywhere on your networks and on the internet, on purpose:** that's where people have their
mail server, their homeserver and what takes a webhook. Whoever can change channels can have Panoptes connect
there, and sees whether that worked and the status code, but not what the other end has answered. These are out
of bounds, also if a name only points there later, and Panoptes follows no redirects:

- this host, and Panoptes' own services, such as the database and the message bus
- link-local addresses, among them the ones where clouds hand out credentials to their machines
- multicast, broadcast and reserved addresses

The provider of [single sign-on](#single-sign-on) is reached the same way, and so is a directory under Settings, Signing in. A directory can
only be on port 636 or 389, unless the host allows another one. **Whoever tests a directory can tell from the outcome which hosts answer
on these ports.** Only administrators can, ten times in ten minutes together, and it's in the log of changes. If your mail server runs on this
very host, allow its address with `PANOPTES_NOTIFIER_ALLOW`, best with the port.

**The secrets of alert channels are encrypted in the database, and so are the addresses of webhooks,** because
many services have a secret in those. The key is in `deploy/compose/secrets/secrets_key`, so the database alone
doesn't give them away. Addresses from before they were encrypted can stay in the database's files until
Postgres needs the space. If you fear that somebody has copied those files, or has an old backup and its key, have
the services make new addresses for your webhooks, and enter them under Monitor, Channels.

**With that key, Panoptes also encrypts** the logins of switches, the password of a directory's service account, and the client secrets of providers that people sign in with. **To replace the key,**
for example because somebody has seen it:

1. Make a new one with `openssl rand -hex 32`, and put it into the first line of `deploy/compose/secrets/secrets_key`. **Leave the old one in the line below.**
2. Run `docker compose -f deploy/compose/compose.yaml up -d --force-recreate panoptes`. The central services start again, which takes less than a minute. They encrypt everything again with the first key when they start, and say so in the log.
3. Look at the log. If it says that something can't be opened, somebody has to enter that again.
4. Only then take the old line out, and run the same command once more. **A backup from before still has the old key in it.** If you restore one, the old key is back in use, so do these steps again.

The old key alone opens no file of `backup.sh`: that takes the key to your backups. But whoever has seen it can read these secrets in any other copy of the database from before, so delete the ones you don't need.

If you take the old key out too early, nothing opens what it had encrypted. The page then says which directory or provider needs its secret again. If you still have the old key, put it back into the second line.

**Whoever got into the message bus or into enrollment, which hosts talk to before they've proven who they are, couldn't connect from there to the
internet or your other networks.** What remains: single packets can still get out, and services on this very host can be reached.

**A security system can take a worker for an attacker,** above all while it scans every port: tell it the address of the worker's host.

**An eye or a worker that you've removed is out at once:** its connection is closed, and it can't make another one.
There's one thing left. For a job that it had, a worker could still upload pictures, until 15 minutes after the
job's last moment. They're never shown, and are deleted later.

## What it leaves out

Anybody on a network can send whatever they like, as often as they like. So Panoptes only believes and
keeps so much of what it overhears. You may notice this:

- **A conflict over an address can take five minutes to show up.** When a device is overheard using an
  IPv4 address, that counts once in five minutes. The answers to an eye's own questions always count.
- **A known device keeps its name from DHCP if somebody else sends the new one.** Only the device itself
  can change it. That matters if an eye hears it only through a DHCP relay or a repeater. You can name
  the device yourself.
- **512 announced services are kept for a device.** These are the ones from mDNS, UPnP and NetBIOS. What
  workers find on its ports doesn't count towards that.

### Delayed observations after a deletion

An eye keeps observations for up to seven days or 512 MB, whichever limit it reaches first.
To shorten that time, set `PANOPTES_OUTBOX_MAX_AGE=48h` for two days in the `.env` beside `eye.yaml`
and repeat the command that started the eye. Above `168h` the eye uses seven days and reports the limit in its log and health file.
The bus can wait longer. If a deletion intervened in the organization, ingest counts observations
older than eight days as `too_old_after_deletion` and leaves them out. This can lose unrelated old
observations during a long outage. Without an intervening deletion this extra cutoff does not apply.
Keyed deletion markers protect late arrivals for eleven days. When a MAC is shared, only observations
from the deleted owner's address spaces are suppressed by its marker.
