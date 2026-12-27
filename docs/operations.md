# Keeping Panoptes running

Run these commands from the top of the repository on the central host.

- [Is everything all right?](#is-everything-all-right)
- [Backups](#backups)
- [Restoring](#restoring)
- [Upgrading](#upgrading)
- [Turning search on or off](#turning-search-on-or-off)
- [Logos](#logos)
- [Disk](#disk)
- [When an eye or a worker is shut out](#when-an-eye-or-a-worker-is-shut-out)
- [Single sign-on](#single-sign-on)
- [Signing in with a directory](#signing-in-with-a-directory)
- [Computers from Active Directory](#computers-from-active-directory)
- [Confirming who you are](#confirming-who-you-are)
- [The log of changes](#the-log-of-changes)
- [Guest networks](#guest-networks)
- [Unknown DHCP servers](#unknown-dhcp-servers)
- [Two switches or routers that share an address](#two-switches-or-routers-that-share-an-address)
- [Errors and power at each port](#errors-and-power-at-each-port)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Everything through one port](#everything-through-one-port)
- [Certificates](#certificates)
- [Replacing the key for passwords](#replacing-the-key-for-passwords)

## Is everything all right?

This says what needs attention and what to do about it:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor
```

If it can't run, see what isn't up:

```sh
docker compose -f deploy/compose/compose.yaml ps --all
docker compose -f deploy/compose/compose.yaml logs --tail 50 panoptes
```

## Backups

Panoptes makes one every night and before each upgrade, in `deploy/compose/backups/`. This has them go to another disk:

```sh
deploy/compose/setup.sh --backups /mnt/backups
docker compose -f deploy/compose/compose.yaml up -d --wait
```

**Only the 14 newest in that directory stay,** also those of another installation.

This shows their key. **Write it down, because nobody can open a backup without it.**

```sh
deploy/compose/backup.sh --show-key
```

This makes one now:

```sh
deploy/compose/backup.sh
```

## Restoring

**Before restoring, check who should have access and where alerts should go.** Accounts, API keys and notification channels removed since
the backup can become active again, even on the same host. Each enabled channel can receive a restore notice as soon as services start.
If access or recipients have changed, restrict access to the recovery administrator and keep the host from contacting obsolete destinations
until you finish the review. Keep a separate record of changes made after the backup. The restored log lacks those changes.

On a new host, [get the source](install.md#1-get-the-source), and don't run `setup.sh`. Then:

```sh
deploy/compose/restore.sh /mnt/backups/panoptes-20260131T023000Z.backup
```

If the host has another address than before, add `--address 192.0.2.20`, and enroll all eyes and workers again.

To go back to a backup on the host that's running, add `--replace`. **It deletes what's there now.**

After startup, compare the restored settings with your records before reopening access or delivery.

1. Under **Settings > People**, confirm your administrator access, check roles and disable accounts that should no longer have access.
2. Under **API > Keys**, check both search and lookup keys. Revoke any that should no longer work.
3. Under **Monitor > Channels**, verify each destination and turn off obsolete channels. Check that the intended recipients received the restore notice.

What was found since the backup is lost, and so are all screenshots. New network gear gets no login for an hour. Deleting old devices and reading
printers, battery backups and storage boxes over SNMP stay off until you turn them on again under **Settings**.

On the same host, these are as they were last: exclusions, what isn't scanned or read in ranges, management networks and switches, networks for
visitors, where workers scan, whether pictures of cameras are taken, and which eyes and workers are shut out. If you've turned on trying every port since
the backup, turn it on again. On a new host, they're as in the backup, so change them again within that hour. What's excluded or turned off in a newer
backup in the same directory stays so there, too.

## Upgrading

This makes a backup, and starts the newest version:

```sh
deploy/compose/upgrade.sh
```

Then [upgrade the eyes and the workers](install.md#upgrade).

If you give the networks fixed addresses in an override file, each needs a subnet there. The central services have `data`, `search`, `bus`, `doors`,
`central` and `internet`; this shows what you'd get:

```sh
docker compose -f deploy/compose/compose.yaml -f <your file> config
```

This returns to the version before:

```sh
deploy/compose/upgrade.sh --back
```

If it says that this takes the backup from before the upgrade, **what's been found since is lost, and so are all screenshots:**

```sh
deploy/compose/upgrade.sh --back --restore
```

## Turning search on or off

Without search, Panoptes needs 3 GB less memory, and has no searches, reports or rules for alerts. This turns it on:

```sh
deploy/compose/setup.sh --search
docker compose -f deploy/compose/compose.yaml up -d --wait
```

This turns it off:

```sh
deploy/compose/setup.sh --no-search
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml --profile search rm --stop --force opensearch
docker volume rm panoptes_opensearch
```

### When search has devices wrong

Every night, Panoptes compares the search index with the database, and puts right what differs. The line `search` of the doctor says what it
found. To have it done now:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app compare-search
```

## Logos

Put PNG files of up to 200 kB and 512 by 512 pixels into a folder, and its path into `deploy/compose/.env`:

```sh
PANOPTES_LOGOS_DIR='/srv/panoptes-logos'
```

| For | The file's name |
|---|---|
| what a device runs | `macos.png`, `debian.png`, `esxi.png` and so on, as in [systems.go](../internal/classify/systems.go) |
| who made it | the name under "Made by" on its page, such as `ubiquiti.png` or `raspberry-pi.png` |
| software and web technologies | the name on the device's page, such as `openssh.png`, `jquery.png` or `asp-net.png` |

The first command is for a new path, and the second for new files:

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml restart panoptes
```

## Disk

| | 500 devices | 5,000 devices |
|---|---|---|
| The database after two years | 3 GB | 26 GB |
| Screenshots | 3 MB for each device with web pages | the same |
| Data about vulnerabilities | 2 GB | 2 GB |
| The message bus, while something is down | 10 GB | 10 GB |

When the disk is filling up:

1. See what takes the space: `docker system df -v`
2. Remove what's left over from building images: `docker builder prune`
3. Keep less history: put `PANOPTES_HISTORY_KEPT='4380h'` for half a year into `deploy/compose/.env`, and run
   `docker compose -f deploy/compose/compose.yaml up -d`. **What's older is deleted for good.**

If the host's clock has jumped, Panoptes deletes nothing old until somebody confirms the date under **Settings > Old devices**, or here. **With a wrong
date, it deletes history that you still want.**

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app clock --today 2026-12-24
```

### Deleting devices

Under **Settings > Old devices**, the owner lets administrators delete a device on its page, and has Panoptes delete devices by itself that nobody
has seen for 800 days, or for 450 if they make up their MAC address. **What's deleted is gone for good.**

### When it's full

Until there's room again, nothing new is stored, nobody can sign in, and there may be no alerts. Make room as above. NATS starts again by itself within ten
minutes, or at once with this:

```sh
docker compose -f deploy/compose/compose.yaml restart nats
```

## When an eye or a worker is shut out

Panoptes shuts out for 15 minutes whoever floods the message bus, and sends an urgent alert. If somebody else may have its host or its keys, revoke it under
**Settings > Eyes** or **Settings > Workers**, set the host up from scratch, and let it back in with a new token. Otherwise, report it with this log:

```sh
docker compose -f deploy/compose/compose.yaml logs --tail 50 nats-auth
```

If the log says `no eye or worker has the key`, change the keys that enrollment signs with: see
[the decision about the message bus](decisions/20261222-nats-auth-identities.md).

## Single sign-on

See [Signing in with the account from work](single-sign-on.md).

## Signing in with a directory

People can sign in with their name and password from Active Directory, OpenLDAP or FreeIPA.

1. In the directory, make an account for Panoptes that can only read.
2. Under **Settings > Signing in**, add the directory, with that account.
3. Test it, and turn it on.

Whoever comes for the first time waits under **Settings > People** until an administrator lets them in, or gets the role of their group at once.
For roles by group, the directory needs this:

| Directory | What it needs |
|---|---|
| Active Directory | The account is in the group Windows Authorization Access Group. With several domains, use Global Catalog servers, and add each domain as a directory of its own. |
| OpenLDAP | The account can see `member` in each group. `posixGroup` and `groupOfUniqueNames` don't work. |
| FreeIPA | The account can see `member` in each group. |

After you change that account's password, edit the directory here, test it and turn it on again. Until then, only the owner and others with a password of
Panoptes' own can sign in.

## Computers from Active Directory

Under **Settings > Directory computers**, Panoptes reads the list of computers once a day, with the login from **Signing in** or with an account of its own.
An ordinary domain account is enough. If this server uses the domain's DNS servers, the names in the list lead to their devices, and a server shows its edition and until when Microsoft supports it.

Panoptes also reads the full name and the department of [people who have signed in to the network](whose-devices.md), and of nobody else.

## Confirming who you are

Some changes ask for your password again if you haven't signed in within the last ten minutes. If the page says that your provider doesn't show that you've
just signed in, the output of `panoptes` says why:

| It says | What to do |
|---|---|
| its ID tokens have no `auth_time` | Have the provider put that into its ID tokens. |
| it let them through without asking | Have the provider respect `prompt=login` and `max_age`. |
| one of the clocks is wrong | Set the provider's or this host's right. |

Google can't do it. Administrators who sign in there need a password in Panoptes: the owner removes their link under **Settings > People**.

## The log of changes

**Settings > Log of changes** says who changed what.

If the owner can't sign in any more, or somebody else is to be the owner, this asks for a new password:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password
docker compose -f deploy/compose/compose.yaml exec panoptes /app owner-password --user NAME
```

### When it can't be written

Searching, eyes, workers and alerts go on, but every change in the web UI is refused. If the disk is full, [make room](#when-its-full). Otherwise, this puts back
what the log needs:

```sh
docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes \
  -c 'GRANT SELECT, INSERT ON audit_log TO panoptes_app' \
  -c 'CREATE TABLE IF NOT EXISTS audit_log_default PARTITION OF audit_log DEFAULT'
```

## Guest networks

Under **Settings > Visitors**, press **Mark a network**, and enter the guest network. Mark the gateway and your own equipment there as known first, or they
count as visitors too. Visitors stay out of ordinary searches and alerts, and go a day after they were last seen.

## Unknown DHCP servers

An unknown DHCP server is an urgent alert. On a new network, add the right one under **Settings > DHCP servers**. If another one belongs there too, press **This
server belongs here** next to it.

## Two switches or routers that share an address

Read each box at its own address, and not at the one that they share.

## Errors and power at each port

Panoptes asks each switch once an hour how many frames went wrong on each port, and how much power it gives. This leaves one out:

```sh
docker compose -f deploy/compose/compose.yaml exec panoptes /app port-health off SWITCH
```

`SWITCH` is a name or an address, or `all` for those that there are now. `on` has it asked again.

## Behind a reverse proxy

1. Say in `deploy/compose/.env` where people open Panoptes, and which addresses your proxies connect from:

   ```sh
   PANOPTES_PUBLIC_URL='https://panoptes.example.com'
   PANOPTES_API_PROXIES='192.0.2.7/32'
   ```

2. Have the proxy add the address of whoever connects to `X-Forwarded-For`, and keep the `Host` header.
3. Let only the proxy reach the web UI's port, because anybody else at those addresses could claim to be somebody else.
4. Run `docker compose -f deploy/compose/compose.yaml up -d`.

**To see whether it works,** change something small: the [log of changes](#the-log-of-changes) has to show your computer's address, and not the proxy's.

## Everything through one port

Behind an ingress or another reverse proxy, port 443 is enough for the web UI, eyes and workers. Point these three names to the proxy:

| Name, for example | Goes to | Who ends TLS |
|---|---|---|
| `panoptes.example.com` | the web UI, port 8443 | the proxy |
| `enroll.panoptes.example.com` | enrollment, port 8444 | Panoptes |
| `bus.panoptes.example.com` | NATS, port 4222 | Panoptes |

1. Put all names that you use into the certificates:

   ```sh
   deploy/compose/setup.sh --name panoptes.example.com --name enroll.panoptes.example.com --name bus.panoptes.example.com
   ```

2. Say in `deploy/compose/.env` where eyes and workers find it, always with the port for the bus:

   ```sh
   PANOPTES_ENROLL_URL='https://enroll.panoptes.example.com'
   PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443'
   ```

3. For the web UI, follow [Behind a reverse proxy](#behind-a-reverse-proxy).
4. Set up the proxy as below. It has to pass the last two names on without ending TLS.
5. Run `docker compose -f deploy/compose/compose.yaml up -d --force-recreate`.

**With eyes or workers from before,** keep ports 8444 and 4222 open, and list both ways until each has new keys (**Give it new keys**):
`PANOPTES_EYE_NATS_URLS='tls://bus.panoptes.example.com:443,tls://192.0.2.10:4222'`

On a worker's host with hostguard, enter the proxy's address with port 443 for `nats` and `agent_endpoint` in `/etc/panoptes/hostguard.toml`.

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

## Certificates

The doctor says 30 days before one expires. This replaces it:

```sh
deploy/compose/setup.sh
docker compose -f deploy/compose/compose.yaml up -d --force-recreate
```

To replace the authority too, move `deploy/compose/secrets/ca` away first, and enroll all eyes and workers again.

## Replacing the key for passwords

`deploy/compose/secrets/secrets_key` encrypts the passwords and logins in the database. If somebody may have seen it:

1. Make a new one with `openssl rand -hex 32`, and put it into the first line of that file. **Leave the old one in the line below.**
2. Run `docker compose -f deploy/compose/compose.yaml up -d --force-recreate panoptes`.
3. Read its log. If something can't be opened, enter that again.
4. Take the old line out, and run the same command once more.

Backups from before still have the old key in them.
