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

This says what needs attention and where to look, and changes nothing. It exits with 1 if there's something, so a scheduled job can run it.
Shortly after a start or a restore, `search` and `NATS guard` can still be on their way. Ask it again then.

These lines need more than what they say:

| Line | What to do |
|---|---|
| `services` | Look at what it names first. |
| `changes` | Until it's mended, nobody can change anything in the web UI: [When it can't be written](#when-it-cant-be-written). |
| `outbox` | Look at NATS. It may need a restart after [a full disk](#when-its-full). Nothing is lost while messages wait. |
| `disk`, `database` | [Disk](#disk) |
| `clock` | Confirm the date: [Disk](#disk). |
| `NATS` | Look at its log. Eyes keep what they find until it's back. |
| `NATS accounts` | Use the version of NATS in `deploy/compose/nats.yaml`. With another one, a stolen eye may be able to stop the others. |
| `NATS guard`, `NATS access` | Read the log of `nats-auth`: [When an eye or a worker is shut out](#when-an-eye-or-a-worker-is-shut-out). |
| `queue OBS`, `queue IDX`, `queue EVT`, `queue RESULTS` | After an outage, a long queue is normal while it gets shorter. If the role `notifier` is away for more than 7 days, nobody is alerted to older events. They're under Monitor, Events. |
| `search` | It says how to build the index again. |
| `enrollment` | An eye that can't renew its access is cut off within a day. |
| `eye` | Read the log on the eye's host. |
| `directory` | Edit and test it under Settings, Signing in. The owner can sign in with a password meanwhile. |
| `alerts` | Test the channel in the web UI. |
| `network sign-ins` | Some [sign-ins](network-signins.md) were skipped at a limit: Settings, Network sign-ins. |
| `certificate` | [Certificates](#certificates) |
| `backup` | Read what the nightly job says: [Backups](#backups). |
| `vulnerabilities` | If the data is from the future, a clock was wrong here or where a bundle was made. |

If `exec` itself fails, the container isn't running:

```sh
docker compose -f deploy/compose/compose.yaml ps --all
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

The doctor doesn't look at workers, or at anything on the hosts of eyes.

## Backups

Give each installation its own backup directory, and mount the disk or share before the first run.

```sh
deploy/compose/backup.sh --to /mnt/backups --keep 14
```

This writes one encrypted file with the database, the settings, the secrets and the keys of the message bus, while everything runs.
**`--keep 14` keeps the 14 newest files named `panoptes-*Z.backup` there and deletes the rest, even if another installation made them.**

**The first backup makes a key and shows it. Write it down, and keep it somewhere other than on this
host.** Without it, nobody can open your backups. `deploy/compose/backup.sh --show-key` shows it
again for as long as the installation is there.

Put the files on another machine. For a backup every night, add this to the crontab of a user who may use Docker:

```
30 2 * * * cd /home/you/panoptes && deploy/compose/backup.sh --to /mnt/backups --keep 14
```

If the disk or share isn't mounted later, the script stops. It can't tell whether the right one is.

| Not in a backup | What that means |
|---|---|
| The record of deleted devices | A [restore](#restoring) on the same host uses the `deletions` volume for it. |
| The search index | It's built again from the database. |
| Screenshots | A device has none until a worker has looked at it again. The text that was read from the current ones is in the backup, and it can be anything that was on a page. |
| Messages on their way at that moment | They're lost. |
| The keys of eyes and workers, which are on their hosts | If you lose such a host, enroll it again. |

## Restoring

On a new host, first do step 1 of [Installing Panoptes](install.md) with the newest version. An older one has to be at least the version
that the backup is from, and step 3 builds its images. Don't run `setup.sh`. Then:

```sh
deploy/compose/restore.sh /mnt/backups/panoptes-20260131T023000Z.backup
```

It asks for the key. Give the new host the old address if you can. With another one, add `--address 192.0.2.20`, and enroll all eyes
and workers again.

To go back to a backup on the host that's running, add `--replace`. **It deletes what's there now**,
screenshots included, except for the settings and secrets, which it moves to
`deploy/compose/replaced-...`. An eye or a worker on the same host stays.

Restore runs migrations and replays manual deletions before opening any service. Keep the Compose
deletions volume with this installation. If it is missing, recover it first. A new host without
that volume has no record of later deletions. If replay fails, keep the services stopped, correct
the reported problem and run the same restore again with `--replace`.

After that, everything is as it was when the backup was made. **What was found since then is lost.** Look through these:

- **People, eyes and workers** that you've removed or shut out since are back, so remove them again. Those that you've added since are gone.
  Everybody has to sign in again.
- **Keys** for lookups, scripts and [network sign-ins](network-signins.md): one that you've revoked since works again, and one that you've
  made since is gone. A server that you've deleted since is back with its records.
- **Old devices** aren't deleted by themselves any more. Look through Settings, Old devices, and [turn it on again](#deleting-devices).
- **If new network gear is read by itself, that pauses**, whatever the backup had. It doesn't know which networks you've
  made smaller since, which logins you've taken out, or what you've said to leave alone. Gear that's read already goes on. Look at the
  list of each network under Settings, Network gear, and press again.
- **No community string goes to new network gear by itself any more**, whatever the backup had. It doesn't know whether you've
  turned that off since. Gear that's read already goes on. If you still want it, turn it on again for each network under Settings,
  Network gear.
- **Alerts:** every channel sends "Restored from a backup of … This channel works." If it doesn't arrive, the channel's password may have
  changed since.

And know this:

- **Devices that somebody has deleted stay deleted** on the same host. To get one back, restore on another host. One that was deleted together
  with a device that stays, or that an eye still reports from before, can come back: delete it again.
- **Signing in with a directory** starts again after half an hour, and tests of directories have to be made again. Keys of people from a directory or a
  provider's group pause until it has said that they're still there.
- **Network sign-ins from after the backup are missing**, because no server sends them again.
- Search is empty until its index is built again.

If it was the wrong backup, restore the right one.

**The bot on Matrix stays the same,** and nobody has to verify it again. If you've given it a new access token since the backup, put that into
`deploy/compose/secrets/matrix_access_token` again. If you can't, sign in as the bot with the recovery key that you've kept:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app matrix-setup
```

Without the recovery key, `matrix-setup --new` gives it a new identity, and everybody has to verify it again.

**A worker on the central host** has to enroll again on a new host, and `restore.sh` says how. If you use the [AppArmor profile for the
browser](install.md#9-add-a-worker), load it there.

Try a restore once before you need it, on another machine and with `--address`. Whoever gets alerts hears from the copy as well, so tell
them, and remove the copy when you're done.

## Upgrading

```sh
deploy/compose/upgrade.sh
```

It makes a backup, gets the newest version with its images, and starts it. Panoptes is away for less than a minute, and eyes send
afterwards what they found meanwhile. If anything goes wrong before the new version starts, the old one stays as it is.

| To | Add |
|---|---|
| get a certain version | its tag or commit |
| build the images here, which takes some minutes and the plugin `docker buildx` | `--build` |
| put the backup on another disk | `--to` |

**The central services go first.** Then upgrade the eyes, and the workers last, one at a time. [Installing Panoptes](install.md#later) has the
commands under "Upgrade". Those of the version before go on working, and there's no hurry unless an eye's or a worker's page says that the
central services can't hear it. An eye keeps what it finds until then, as long as it has room. What a worker finds gets lost, and is looked
for again. Don't skip versions with eyes: only the one before is tested.

**If you give the networks fixed addresses** in an override file, each needs a subnet there, or Docker picks one that may be yours. The central services have `data`, `search`, `bus`, `doors`, `central` and `internet`; `bus` and `doors` are new since December 2026, and NATS and
enrollment moved from `central` to `doors`. This shows what you'd get, and starts nothing:

```sh
docker compose -f deploy/compose/compose.yaml -f <your file> config
```

**To return to the version before:**

```sh
deploy/compose/upgrade.sh --back
```

The data stays. Search is away for some minutes until its index is built again. With an OpenSearch of your own, `--back` asks you to stop
Panoptes and delete the index yourself. `upgrade.sh` refuses an older version by its tag or commit if that one can't delete the index.

Some upgrades change the data in a way that the version before can't use. `upgrade.sh` says so beforehand, and `--back` refuses then. The way
back is the backup that the upgrade made. **What's been found since is lost, and so are all screenshots:**

```sh
deploy/compose/upgrade.sh --back --restore
```

`docker image prune --all` and `docker builder prune` remove old images. `--back` then needs the internet to get its images again.

### What to know about single versions

- **December 2026, virtual machines:** machines with several network cards on Nutanix, oVirt or Incus can show up as two devices once. Choose
  "It's the same as another one" on the page of either.
- **December 2026, devices behind a router:** a device that only routers know is gone after 24 hours in which no router reached it. The number of
  devices can drop once, a day after the upgrade, without alerts. Later ones are news like any other. If a router couldn't be read for many
  hours, or you've replaced its entry, a device can be shown as gone until the router lists it anew.

## Turning search on or off

Without its search index, Panoptes needs 3 GB less memory. Then there are no searches, reports, downloads, rules for alerts, tracked searches
under Trends, or overview of all screenshots. This turns search on, and builds the index within a few minutes:

```sh
deploy/compose/setup.sh --search
docker compose -f deploy/compose/compose.yaml up -d --wait
```

If `setup.sh` says that OpenSearch needs a higher `vm.max_map_count`, see [step 2](install.md#2-make-the-settings-and-secrets) of the
installation.

This turns it off, and deletes the index:

```sh
deploy/compose/setup.sh --no-search
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml --profile search rm --stop --force opensearch
docker volume rm panoptes_opensearch
```

## Logos

Panoptes brings no logos of other companies. If you may use some, put them into a folder, and its whole path into `deploy/compose/.env`:

```sh
PANOPTES_LOGOS_DIR='/srv/panoptes-logos'
```

**Whoever puts logos there answers for their use.**

There can be 4096, each a PNG file with up to 200 kB and 512 by 512 pixels. The file's name says what it's for:

- **What a device runs:** `macos`, `windows`, `debian`, `esxi`, `routeros` and so on, as listed in
  [systems.go](../internal/classify/systems.go). `linux` also counts for Debian and others that have none of their own.
- **Who made it:** the name under "Made by" on its page, in small letters, with a dash for anything else: `ubiquiti.png`, `raspberry-pi.png`.

A system's logo comes before the maker's. The first command is for a new path, and the second for new files. The log says why it left one out.

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml restart panoptes
```

## Disk

For 500 devices, 20 GB free is comfortable, and for 5,000 devices 100 GB, without backups. These are estimates from a simulated company with
the default settings. The doctor shows the real size of the database.

| | 500 devices | 5,000 devices |
|---|---|---|
| **The database after one year** | **about 2 GB** | **about 16 GB** |
| **After two years, and from then on** | **about 3 GB** | **about 26 GB** |
| [Network sign-ins](network-signins.md) | | about 0.5 GB |
| Screenshots, if workers take them | 3 MB for each device with web pages | the same |
| Data about vulnerabilities, if you use it | up to 2 GB | up to 2 GB |
| The message bus, while something is down | up to 10 GB | up to 10 GB |

Phones that come and go take the most. A network of servers needs far less, and one with many guests more. Images come on top, and
`docker system df` shows how much they take.

Panoptes cleans up by itself:

| What | How long it stays |
|---|---|
| Raw evidence: who was seen where, and when | 14 days |
| Records of each sweep and each reading of a switch | 14 to 45 days |
| On which days each device was there | 90 days |
| [Who signed in](network-signins.md) on each device to the network | the last 150 days with a sign-in for each account. Refused computer names and computers' own accounts: 90 days. See [whose a device is](whose-devices.md) |
| [Who was refused](network-signins.md#refused-sign-ins) as they signed in to the network, and on which MAC addresses each person was let in | 90 days |
| When eyes were offline, or lost what they saw | 97 days |
| Events, and the history of addresses, names, services and places | 2 years. Set `PANOPTES_HISTORY_KEPT`. |
| The list of sent alerts | 90 days. Set `PANOPTES_ALERTS_KEPT_DAYS`. |
| The daily numbers of the trends | 2 years. Set `PANOPTES_TRENDS_KEPT_DAYS`. |
| Old settings of eyes | the newest 10 of each eye |
| Devices | for good, unless you [turn on](#deleting-devices) that they can be deleted. One that nobody has seen for 90 days is hidden, or for 30 if it makes up its MAC address. It comes back with its history when it's seen again |

This counts the devices that could be deleted, and deletes nothing. `--in 4380h` counts for half a year from now:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app old-devices
```

**If the host's clock jumps, Panoptes stops deleting what's old.** After more than 2 days without it within 30, and when it's new, it goes on
once it has been running on 8 days. After more than 60 days, or if the date goes back, somebody has to say that the date is right. Every channel
gets a message then, and another one each week. An administrator can confirm it under Settings, Old devices, or here. Look the date up on
something else than this host. Without `--today`, the command only shows the dates:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app clock --today 2026-12-24
```

**If somebody confirms a wrong date, history that's still wanted is deleted.** A clock that's up to 60 days ahead has to be set right within
those 8 days. This applies to history, evidence, what eyes and switches have reported, sign-ins, and old devices that are hidden or
deleted. **Alerts, the numbers of the trends and records of scans go by the host's clock.**

If you go back to a version that doesn't look at the clock yet, and keep the data, **nothing old is deleted while it runs**, and the disk fills up.

**You're told before it's full.** The event log, and the channels that also hear of silent eyes, get this once each:

| | When |
|---|---|
| A disk is filling up | Less than 20% is free, or it will be full within 14 days |
| Urgent | Less than 10% is free, or it will be full within 3 days |
| There's room again | At least 22% is free, and it lasts 16 days or more |

If the alert names an eye that sends far more than usual, and you don't know why it does, somebody else may have its keys: revoke it under
Settings, Eyes.

**When the disk is filling up:**

1. See what takes the space: `docker system df -v`, and the line `database` of the doctor.
2. `docker builder prune` removes what's left over from building images, which is often the most.
3. Keep less history: put `PANOPTES_HISTORY_KEPT='4380h'` for half a year into
   `deploy/compose/.env`, and run `docker compose -f deploy/compose/compose.yaml up -d`. **What's
   older is deleted for good**, a month at a time, within a day.

### Deleting devices

**It's off until you turn it on.** The first of two switches lets an administrator delete a device on its page. With the second one, Panoptes
deletes devices by itself that nobody has seen for 800 days, or for 450 if their MAC address is randomized:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c \
  "INSERT INTO deletion_settings (org_id, by_hand, by_age, set_at) SELECT org_id, true, false, now() FROM organizations
   ON CONFLICT (org_id) DO UPDATE SET by_hand = EXCLUDED.by_hand, by_age = EXCLUDED.by_age, set_at = now()"
```

This sets both switches, even if they were already set. It turns on manual deletion and turns off automatic deletion.
Use `true, true` for both, or `false, true` for automatic deletion alone.

**What's deleted is gone for good**, with its history. Only a backup still has it, and see
[Restoring](#restoring) for what that takes. A device that's still there comes back as a new one when it's seen again. Messages that were
sent still name it, and so do older entries in the log of changes. Digests do for up to 90 days.

**Check your alert channels before turning automatic deletion on.** Choose an enabled channel for “Eye offline” alerts at all sites.
Panoptes sends a message a week before the first devices go, and another for each day on which any went. The week counts
even if nobody receives the message. Turning deletion back on, shortening the wait or going a month without a deletion starts another week of
notice. If the date is in doubt, the week starts once Panoptes knows the date.

**Settings > Old devices** shows what would go today, in a year and in three years, when the first can go, and what holds them up. Viewing it
changes nothing.

Each hourly run tries up to 500 devices per organization, starting with those last seen longest ago, and stops after a minute. To stop it yourself,
even in the middle of a run:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c \
  "UPDATE deletion_settings SET by_age = false, set_at = now()"
```

**A day counts only** if every eye at the site checked in during at least six hours of that UTC day and an eye completed a sweep or a switch
or router reading that covered the device's last network. Days recorded while automatic deletion was off count too. A silent eye pauses the count
until it returns or you revoke it. If a device moves to a network that no eye watches, it can still look absent while the days count. It also has
to have been hidden for at least seven days.

`kept_days` and `randomized_days` in the same table say after how many days. They can't be less than 180 and 90. For randomized addresses, the
shorter of the two applies. In a network with many strangers, 180 for `randomized_days` is better.

**These stay, however old they are:** devices without a known site and network, devices named in the network settings, switches with other
devices plugged into them, devices with alerts, and devices that somebody has given a name, notes, tags or a type, marked as known, merged or
set up differently.

**A switch, router or access point that you delete** is left alone by its management network, also after a restore, until you tick it in the
list of network gear. For that, its MAC addresses, serial numbers and SNMPv3 engine ID stay. If it comes back with another address or behind
a router, it can get the login once before Panoptes recognizes it.

Panoptes notes down that something was deleted, and the application can't remove that note. It doesn't prove by whom.

### When it's full

Make room first, as above. **Nothing in the web UI makes room:** Postgres keeps the space of what's deleted to use it again. Then ask the
doctor whether everything goes on:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor
```

| | What it does | Once there's room again |
|---|---|---|
| Screenshots | With less than 1 GB free, no new ones are kept. | goes on by itself |
| OpenSearch | From 95% on, it refuses changes. Search works, but gets out of date. | catches up by itself, once less than 90% of the disk is in use |
| Postgres | Stores nothing new. Signing in, every change and `owner-password` fail. It can also crash, and then the web UI doesn't work at all. | goes on by itself, within a minute or so |
| NATS | Stores nothing more of the kind that it had no room for, such as what eyes find. `docker compose -f deploy/compose/compose.yaml ps` calls it unhealthy. | **needs a restart** |

NATS restarts by itself within ten minutes of having 1 GB free. To do it now, and always if you run Panoptes without these Compose files:

```sh
docker compose -f deploy/compose/compose.yaml restart nats
```

Eyes keep what they find for up to 7 days or 512 MB, and then drop the oldest. While the disk is full, **you may get no alerts at all**.

## When an eye or a worker is shut out

The role `nats-auth` shuts out whoever sends more than the message bus can take:

| What it did | What happens |
|---|---|
| 50,000 messages or 60 MB a second, for the first time | It's cut off, and can come straight back. |
| The same again within 5 minutes, or for the third time within an hour | It's **shut out for 15 minutes**. You get an urgent alert with its name. |
| More than 200 heartbeats a minute, for 10 seconds or longer | Shut out the first time |
| Logged in to the message bus under another name than its own | Shut out the first time |

It's let in again by itself, and an eye sends then what it collected meanwhile.

**What to do:** find out why it did that. An honest eye sends at most 5,000 messages and 20 MB a second, so
either somebody else uses its host or its keys, or there's a mistake in Panoptes.

- If you can't rule out the first, revoke it under Settings, Eyes or Settings, Workers. Set its host up
  from scratch, and let it back in with a new token.
- If you can, report it, with the log of `nats-auth` and the eye's own.

If the log of `nats-auth` says `no eye or worker has the key`, somebody made up an eye, which takes the keys that the enrollment endpoint signs
with. Change those: see [the decision about the message bus](decisions/20261222-nats-auth-identities.md).

**If you're told that nobody looks for floods,** `nats-auth` isn't running, or can't get to NATS or the database:

```sh
docker compose -f deploy/compose/compose.yaml ps nats-auth
docker compose -f deploy/compose/compose.yaml logs --tail 50 nats-auth
```

You're told again when it's back.

## Single sign-on

People can sign in with their account at Entra ID, Google, Keycloak or another provider that speaks OpenID Connect.
**[Signing in with the account from work](single-sign-on.md)** goes through it step by step, and says how to get in if the provider is down.

What it takes on this host:

- **`PANOPTES_PUBLIC_URL`** in `deploy/compose/.env`, if people don't open Panoptes at the address that `setup.sh` was given.
- **The provider's own certificate authority,** if it has one: put its certificate into `deploy/compose/secrets/extra_ca`.
- **`PANOPTES_NOTIFIER_ALLOW`**, if the provider runs on this very host.
- **A direct way out** to the provider on port 443. Panoptes doesn't use a proxy.

Then run `docker compose -f deploy/compose/compose.yaml up -d`.

## Signing in with a directory

People can sign in with the name and password that they have in **Active Directory, OpenLDAP or FreeIPA**. The owner always has a password
here too. A real Active Directory and FreeIPA are untested so far.

1. In the directory, make an account for Panoptes that may only read. Don't use an administrator's.
2. Under **Settings > Signing in**, add the directory: its servers, that account, and below where people are. The connection is always
   encrypted, on port 636, or on 389 with StartTLS. Paste the certificate of your own authority if the servers have one.
3. **Test it,** and sign in with your own account while you do.
4. **Turn it on.**

Somebody who comes for the first time waits until an administrator gives them a role under Settings, People. Whoever has an account here
already can switch under Settings, Your account.

**Roles by group:** a draft can say which groups give which role. Whoever is in one comes in without waiting, with the highest role that
their groups give, also through groups in groups (up to five levels in OpenLDAP and FreeIPA).

- **Administrator** has to be allowed for each group: whoever manages it, or a group inside it, then decides who runs Panoptes. Domain Users
  and the like can't make administrators.
- More rights come with the next sign-in. Fewer come within about half an hour, and whoever is in none of the groups any more is out.
  **If somebody isn't an administrator any more, their keys pause** until they are one again.
- A role that somebody has under Settings, People, wins. **By group** in the same place leaves it to their groups.
- If you take out a group that makes administrators, whoever is one by that becomes a viewer right away. If you take all groups
  out, all others keep the roles that they have, and whoever is out stays out until an administrator enables them.
- A group is known by its permanent ID. One that was deleted and made again under the same name is another one.

| Directory | What the service account and the groups need |
|---|---|
| Active Directory | The account has to read `tokenGroups`, which the group Windows Authorization Access Group allows. The groups have to be in the same domain. With several domains, use servers that are a Global Catalog, and add each domain as a directory of its own. |
| OpenLDAP | The account has to see `member` in each group. `posixGroup` and `groupOfUniqueNames` don't work. |
| FreeIPA | The same. A group that hides its members looks empty, and then its people lose the role. The account also has to read `krbPasswordExpiration`, which it can by default. |

If a chosen group is gone, can't be seen, or is empty in OpenLDAP, no role changes until you take that group out.

**When somebody leaves,** they're out within about half an hour, and **their keys and enrollment tokens pause** until the directory lets them sign in
again. To keep somebody out for good, disable them here too. Whoever is only removed here comes back as somebody new.

| If you | then |
|---|---|
| change somebody's password in the directory | their sessions here end |
| turn the directory off | nobody asks it any more who has left, so keys go on for good unless you have them pause in the same step |
| give somebody a password instead, or enable somebody who isn't linked to a directory | their keys and tokens that pause go on working |
| run `owner-password` | keys and tokens that pause are revoked |
| change the service account's password | nobody can sign in until you edit the directory, test it and turn it on with the new one |

**If the directory can't be asked, nobody is thrown out,** and whoever leaves meanwhile isn't noticed. Only passwords of Panoptes' own let
anybody in then.

**After three wrong passwords for an account,** Panoptes stops until there was none for 31 minutes, so that the directory doesn't lock it. If single
people have stricter rules there, allow fewer. A stranger who goes on trying can keep somebody from signing in here, and from confirming a change,
for as long as they go on.

People in the group Protected Users, where domain administrators often are, and people with an expired password can't sign in like this. A directory
asks for no second factor. Single sign-on can.

## Computers from Active Directory

Under **Settings > Directory computers**, Panoptes can read the list of computer accounts from Active Directory once a day,
including computers that are switched off. It changes nothing in the directory.

- **With the login from Signing in,** there's nothing else to enter, also if people don't sign in there any more and it's turned off. Deleting it
  under Signing in ends the reading.
- **With an account of its own,** untick "Reuse its login as well". An ordinary domain account with no extra rights is enough. Take away its
  right to add computers to the domain (a default domain account can otherwise join up to ten machines). It can read most of the directory.
  Panoptes asks only for computer entries and never requests passwords, LAPS attributes, groups or people.
- **"Where computers are"** can stay empty for the whole domain (`defaultNamingContext`), or name an organizational unit.
- **After a wrong password,** Panoptes sends none by itself for a day. To have one tried at once, press Edit and save. That counts towards the
  directory's limit.
- The last sign-in can be up to 14 days behind.
- A computer counts as gone after two complete daily reads without it. If more than 20 % and at least 10 computers are missing at once, it
  takes three.

## Confirming who you are

Some changes last for longer than a session: accounts and rights, keys and tokens, logins of network gear, where alerts go, pictures of screens
or cameras, how people sign in, and what's deleted for good. For these, the page asks for your password if you haven't signed in within the last
ten minutes. Nobody is exempt.

Whoever signs in with a directory or a provider enters their password from there. If the page says that the provider doesn't
show that you've just signed in, the output of `panoptes` says why:

- **It doesn't say when you signed in.** Have the provider put `auth_time` into its ID tokens.
- **It let you through without asking.** It ignores `prompt=login` and `max_age`. Some can be told not to.
- **One of the clocks is wrong,** the provider's or this host's.

**Google never can.** These administrators need a password here: the owner removes their link on the page with the users.

If the log of changes has a wrong password that wasn't yours, somebody may have a session of yours. **Sign out everywhere,** under Settings, Your
account, ends all of them. Then sign in again, and change your password.

## The log of changes

Panoptes writes down who changed what, who signed in or tried to, who exported something, and what was
done with its commands on this host. The entries stay in the table `audit_log` for two years, and Panoptes can't change them. Passwords and
logins of network gear aren't in it. Lookups by programs have a log of their own.

If the owner can't sign in any more, or somebody else is to be the owner, this asks for a new password:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password --user NAME
```

### When it can't be written

**Nothing is changed that can't be written down.** If the disk is full, [make room](#when-its-full). If only the log has a problem, such as after
a restore that went wrong:

| | |
|---|---|
| Reading and searching, eyes, workers, alerts, and lookups by programs | work |
| Signing in, and `owner-password` on this host | work, and are only in the output of `panoptes` |
| Every change in the web UI, what it asks eyes to do, exports, `netdisco-import`, and `port-health` | refused |

The line `changes` of the doctor says what's wrong. These put back what the log needs, and it doesn't hurt to run both:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes \
  -c 'GRANT SELECT, INSERT ON audit_log TO panoptes_app' \
  -c 'CREATE TABLE IF NOT EXISTS audit_log_default PARTITION OF audit_log DEFAULT'
```

## Guest networks

In **Settings → Visitors**, choose **Mark a network**. Select the address space and enter the guest network. Mark the gateway and any equipment
that belongs there as known before you save. If a switch reports guests, include their VLANs.

Devices seen only on guest networks stay out of ordinary searches and new device alerts, and leave the lists a day after they were last seen.
Scanning and name lookups are off unless you turn them on. A visitor seen on an ordinary network is announced as a new device.

To correct a mistake, edit the VLANs or remove the mark. Nobody is told of that.

## Unknown DHCP servers

A wrong DHCP server can send everybody's traffic somewhere else, so an unknown one is an urgent alert. Every interface of an eye has a list
of the servers that belong there:

- **On a new network, add the right one yourself,** under **Settings > DHCP servers**, and look whether another one is on the list already. At first
  everyone who's heard gets on it without an alert, until one of them has been heard five times or somebody adds one.
- **After that, any other is an alert,** once a day for as long as it's there. Find out whose it is. If it belongs there, press **This server
  belongs here** on the event.
- **Before you set up another server,** add it. A DHCPv6 server goes by its DUID, which its own settings show.
- **If a server that doesn't belong there got on the list at first,** take it off. A list without any server never alerts, so don't take the
  last one off.
- **"A device there seems to make up DHCP servers":** at most 5 new ones a day count from the same device, and 20 on an interface. Find out who
  sends them, because a real one could be missing meanwhile.

## Two switches or routers that share an address

With keepalived, and with pairs of firewalls such as FortiGate, Cisco ASA, Palo Alto and Juniper SRX, whichever is on duty answers at a
common address. Read each box at its own address. Otherwise the readings come from one box now and from the other one later, and Panoptes
reports that two devices are using the address.

## Errors and power at each port

These are off for a switch until you turn them on. Panoptes then asks the switch once an hour how many frames
went wrong on each port, and how much power each gives over its cable:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app port-health on SWITCH
```

`SWITCH` is a name or an address, or `all` for those that there are now. With `off`, it ends within a minute. The command says once the eye goes by it.
After a restore, it's off.

## Eyes behind a slow line

What counts is the upload at the eye's site.
**1 Mbit/s is comfortable, and 128 kbit/s is the least that we've tried.** Below that, times run out, and
the same things are sent again and again.

| An eye that reads | sends, about doubled by the connection |
|---|---|
| 500 devices and 12 switches | about 35 MB a day |
| 1,000 devices and 26 switches, in the busiest hour | 4.4 MB, or 10 kbit/s on average |
| 5,000 devices and 125 switches | 270 kbit/s all the time |

After an outage, the eye sends what it has kept, for up to 7 days or 512 MB, and fills the line. One day at 500 devices takes about:

| Upload | Time |
|---|---|
| 10 Mbit/s | 10 minutes |
| 2 Mbit/s | 15 minutes |
| 1 Mbit/s | 20 minutes |
| 0.25 Mbit/s | 50 minutes |

If others need the line too, limit the eye's port 4222 in your router. Enrolling another eye or a worker can fail while the line is that full:
try again when the eye has caught up. A worker can pause its scans meanwhile, and goes on by itself.

## Behind a reverse proxy

**Without `PANOPTES_API_PROXIES`, Panoptes takes everybody who comes through a proxy for the same person:** whoever enters too many wrong
passwords locks everyone out for a while.

- **`PANOPTES_API_PROXIES`** has the networks that all your proxies connect from, as Panoptes sees them, separated by commas:
  `192.0.2.0/24`, or `192.0.2.7/32` for a single address. Only from there does Panoptes believe the header `X-Forwarded-For`. It doesn't start
  with `0.0.0.0/0` or `::/0`.
- **The proxy has to add the address of whoever connects to it to `X-Forwarded-For`,** or replace the header with that address. It also has to
  keep the `Host` header, or some browsers' requests are refused.
- **`PANOPTES_PUBLIC_URL`** has to be the address where people open Panoptes, for links in alerts and for single sign-on.
- **People need HTTPS to the proxy,** or their browser doesn't keep them signed in. From there to Panoptes, it's HTTPS with
  `PANOPTES_API_TLS_CERT` and `PANOPTES_API_TLS_KEY`, as in `deploy/compose`, and plain HTTP without both.
- **Let only the proxy reach the web UI's port.** Over plain HTTP, passwords could be read on the way. And whoever else is in one of
  the networks above could claim to be somebody else. That also goes for everything behind the same address translation (NAT).

**To see whether it works,** change something small and look at the [log of changes](#the-log-of-changes): it has to show your computer's address.
If it shows the proxy's, that address isn't in the setting yet. If it's another one that's the same for everybody, there's one more proxy or
address translation in between.

Eyes and workers have ports of their own: see [Everything through one port](#everything-through-one-port).

## Everything through one port

Behind an ingress or another reverse proxy, port 443 is enough for the web UI, eyes and workers. **The proxy tells them apart by the name that
a connection asks for when TLS begins,** so each needs one of its own. All three point to the proxy:

| Name, for example | Goes to | Who ends TLS |
|---|---|---|
| `panoptes.example.com` | the web UI, port 8443 | the proxy |
| `enroll.panoptes.example.com` | enrollment, port 8444 | Panoptes |
| `bus.panoptes.example.com` | NATS, port 4222 | Panoptes |

**The proxy must pass the last two on as they are, without ending TLS.** Eyes and workers refuse any other certificate than your installation's.

1. **Put the names into the certificates.** List all the names that you use, also those from before:

   ```sh
   deploy/compose/setup.sh --name panoptes.example.com --name enroll.panoptes.example.com --name bus.panoptes.example.com
   ```

2. **Tell Panoptes where eyes and workers find it,** in `deploy/compose/.env`. The port has to be there for the bus, also if it's 443:

   ```sh
   PANOPTES_ENROLL_URL='https://enroll.panoptes.example.com'
   PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443'
   ```

3. **For the web UI, follow [Behind a reverse proxy](#behind-a-reverse-proxy).**
4. **Set up the proxy** as shown below, and start the central services again:
   `docker compose -f deploy/compose/compose.yaml up -d --force-recreate`

**With eyes or workers from before,** keep ports 8444 and 4222 open for now:

- Until you've upgraded all of them, list both ways:
  `PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443,tls://192.0.2.10:4222'`.
- They learn by themselves within a day where the bus is. For the address to renew their access, enroll them again: **Give it new keys** next
  to each shows the commands.

**On a host with [hostguard](install.md),** enter the proxy's address in `/etc/panoptes/hostguard.toml`, with port 443 for both `nats` and
`agent_endpoint`. The worker can then open connections to the web UI as well.

**If you run a NATS server with a configuration of your own,** its section `tls` needs `handshake_first: "200ms"`, as in
`deploy/compose/nats/nats-server.conf`. Without it, an eye's log says that it can't connect to NATS.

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

The proxy may close connections that are idle for a minute.

## Certificates

`setup.sh` makes a private certificate authority and three certificates, for the web UI, for NATS
and for the enrollment endpoint. All of them are good for 10 years. The doctor warns 30 days
before one expires. In that time, this replaces it:

```sh
deploy/compose/setup.sh
docker compose -f deploy/compose/compose.yaml up -d --force-recreate
```

To replace the authority too, move `deploy/compose/secrets/ca` away first. All eyes and workers have to enroll again then.

## Security

**Whoever can change channels can have Panoptes connect** to anywhere on your networks and on the internet, and sees whether that worked and the
status code. This host, Panoptes' own services, link-local, multicast, broadcast and reserved addresses are out of bounds. If your mail server
runs on this very host, allow its address with `PANOPTES_NOTIFIER_ALLOW`, best with the port.

The provider of [single sign-on](#single-sign-on) and a directory are reached the same way, a directory only on port 636 or 389. **Whoever tests a
directory can tell from the outcome which hosts answer on these ports.** Only administrators can, and it's in the log of changes.

**`deploy/compose/secrets/secrets_key` encrypts** the secrets of alert channels, the addresses of webhooks, the logins of switches, the password of a
directory's service account, and the client secrets of providers, in the database. Webhook addresses from before they were encrypted can stay in the
database's files. If somebody may have copied those, have the services make new ones, and enter them under Monitor, Channels.

**To replace the key,** for example because somebody has seen it:

1. Make a new one with `openssl rand -hex 32`, and put it into the first line of `deploy/compose/secrets/secrets_key`. **Leave the old one in the line below.**
2. Run `docker compose -f deploy/compose/compose.yaml up -d --force-recreate panoptes`. It takes less than a minute.
3. Look at the log. If it says that something can't be opened, somebody has to enter that again.
4. Only then take the old line out, and run the same command once more. **A backup from before still has the old key in it.** If you restore one, do these steps again.

Whoever has seen the old key can read these secrets in any other copy of the database from before, so delete the ones you don't need. If you
take the old key out too early, put it back into the second line.

**A security system can take a worker for an attacker,** above all while it scans every port: tell it the address of the worker's host.

**Whoever takes over the message bus or enrollment** can't connect from there to the internet or your other networks, but can send single packets
out and reach services on this very host.

**An eye or a worker that you've removed is out at once.** A worker could still upload pictures for a job that it had, until 15 minutes after the
job's last moment. They're never shown, and are deleted later.

## What it leaves out

Anybody on a network can send whatever they like, so Panoptes only keeps so much of what it overhears:

- **A conflict over an address can take five minutes to show up.** What a device is overheard using counts once in five minutes. The answers to
  an eye's own questions always count.
- **A known device keeps its name from DHCP if somebody else sends the new one.** That matters if an eye hears it only through a DHCP relay or a
  repeater. You can name the device yourself.
- **512 announced services are kept for a device,** from mDNS, UPnP and NetBIOS.

### Delayed observations after a deletion

An eye keeps observations for up to seven days or 512 MB, whichever limit it reaches first.
To shorten that time, set `PANOPTES_OUTBOX_MAX_AGE=48h` for two days in the `.env` beside `eye.yaml`
and repeat the command that started the eye. Above `168h` the eye uses seven days.

After a deletion, observations older than eight days are left out, and counted as `too_old_after_deletion`. **This can lose unrelated old
observations during a long outage.** Late ones of the deleted device itself are held back for eleven days. When a MAC is shared, that only
goes for the deleted owner's address spaces.
