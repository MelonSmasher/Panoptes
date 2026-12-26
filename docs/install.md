# Installing Panoptes

This gets you from nothing to the web UI on one host, and then to a first eye that finds devices:

- **The central services** run on one host, in Docker. That's steps 1 to 5.
- **An eye** looks at the networks that its host is attached to. It can run on the same host or
  on others. That's steps 6 to 8.

The examples use the address `192.0.2.10`. Put in your own.

## What you need

| | Central services | An eye's host |
|---|---|---|
| Processor and system | x86-64 Linux | x86-64 Linux with systemd |
| Memory | 6 GB free, or 3 GB without search | 512 MB free, and 1 GB more for a worker |
| Disk | 20 GB free for 500 devices ([more on that](operations.md#disk)) | 2 GB free |
| Line | | 1 Mbit/s of upload to the central host, or [less](operations.md#eyes-behind-a-slow-line) |
| Docker Engine | 28 or newer | 28 or newer |
| Docker Compose | 2.24 or newer, as the plugin (`docker compose`) | the same |
| Also | `git` and `openssl` | `nft`, from the package `nftables` |

Everything listens on one address of the central host, its **management address**. Browsers, eyes and
workers have to reach these ports there:

| Port | What for | Who needs it |
|---|---|---|
| 8443 | the web UI | you |
| 8444 | enrollment and renewal | eyes and workers |
| 4222 | the message bus (NATS) | eyes and workers |

Behind an ingress or another reverse proxy, port 443 alone can do: [Everything through one port](operations.md#everything-through-one-port).

On Ubuntu Server 24.04, this installs all of it, on the central host and on an eye's:

```sh
sudo apt update && sudo apt install docker.io docker-compose-v2 git openssl nftables
```

For other systems, see [Docker's instructions](https://docs.docker.com/engine/install/).

At first, only root may use Docker. This allows it to your user too, from the next time you log in:

```sh
sudo usermod -aG docker "$USER"
```

**Whoever may use Docker can do anything on that host that root can.** If you don't want that, run everything here as root (`sudo -i`), from
step 1 on. `sudo` in front of `docker` alone isn't enough.

## 1. Get the source

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes
cd panoptes
```

Run everything up to step 5 from this directory.

## 2. Make the settings and secrets

```sh
deploy/compose/setup.sh --address 192.0.2.10
```

Add `--name panoptes.example` for each DNS name of this host that you'll use.

It writes the settings to `deploy/compose/.env`, and passwords, a private certificate authority
and certificates to `deploy/compose/secrets/`. You can run it again at any time: it only adds
what's missing.

If it says that OpenSearch needs a higher `vm.max_map_count`, set that now:

```sh
echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-panoptes.conf
sudo sysctl --system
```

On a small host, `setup.sh --no-search` leaves OpenSearch out. The web UI can't search then, until you
[turn it on](operations.md#turning-search-on-or-off).

## 3. Build the images, if you want to

Step 4 downloads them. To build them from the source instead, you need the plugin `docker buildx` (`docker-buildx` on Ubuntu):

```sh
PANOPTES_RELEASE=$(git describe --tags --always) docker buildx bake -f deploy/images/docker-bake.hcl
```

## 4. Start it

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
```

The command returns once everything is healthy, after about a minute.

## 5. Sign in

Whoever has the setup code creates the first user. It's only in the server's log:

```sh
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443`. Your browser warns you about the certificate. Either accept that for this site, or import
`deploy/compose/secrets/ca/ca.crt` into the browser as an authority for websites.

Enter the code, and choose a name for your organization, a user name and a password.

**Make a backup now.** It has the keys that every eye depends on. This makes one encrypted file, and
shows the key that opens it:

```sh
deploy/compose/backup.sh
```

Write the key down, and copy the file from `deploy/compose/backups/` to another machine. [Keeping
Panoptes running](operations.md) says how to make one every night.

## 6. Get what an eye's host needs

Run this on the eye's host, also if that's the central one, in any directory:

```sh
docker create --pull always --name eye-host ghcr.io/melonsmasher/panoptes-eye-host:dev -
docker cp eye-host:/eye-host .
docker rm eye-host
cd eye-host
```

Steps 7 and 8 run in this directory, `eye-host`. Nothing has started yet.

If you've built the images yourself, or that host doesn't get to the internet, bring them along from the central host first, and
leave out `--pull always`:

```sh
docker save ghcr.io/melonsmasher/panoptes-eye-host:dev ghcr.io/melonsmasher/panoptes-eye:dev | ssh eye.example docker load
```

## 7. Prepare the eye's host

An eye finds the most on networks that its host has an interface on. For several VLANs, configure a VLAN interface for each on the host:

- a static address in that VLAN
- no default route
- no IPv6 router advertisements (`accept-ra: false`)

With netplan, such as on Ubuntu Server, that's a file like `/etc/netplan/70-panoptes.yaml`, which only root may
read (`chmod 600`). `eno2` is the card that the VLANs arrive on, and `192.0.2.250` a free address in VLAN 10:

```yaml
network:
  version: 2
  ethernets:
    eno2:
      accept-ra: false
      link-local: []
  vlans:
    vlan10:
      id: 10
      link: eno2
      addresses: [192.0.2.250/24]
      accept-ra: false
```

`sudo netplan apply` turns it on. Don't leave out the two lines below `eno2`, unless the card is set up elsewhere already. Without them, the
host waits two minutes at every start, and nobody can log in over SSH until then.

**hostguard** keeps such a host from connecting the VLANs to each other, with firewall rules of its own. The eye collects nothing unless it's
running. Install it in the directory `eye-host`:

| The eye looks at | Run |
|---|---|
| VLANs | `sudo ./install.sh --vlan vlan10 --vlan vlan20`, with each VLAN interface that has an address |
| only the network that you manage the host through | `sudo ./install.sh --no-vlans` |
| more cards without VLANs | add them all, such as `--management eno1 --management eno3`, or the eye collects nothing on the others |

It stops if the rules would lock you out. `sudo panoptes-hostguard status` says whether the guard is in place.

**To add an interface later,** write it into `/etc/panoptes/hostguard.toml`, a VLAN into `vlan_interfaces` and any other into
`management_interfaces`, and run `sudo ./install.sh` without options.

> **If you've turned off `panoptes-hostguard` at startup,** as this guide said for a while: run `sudo ./install.sh` of the newest version, and
> then `sudo systemctl enable panoptes-hostguard`.

**Containers that use a GPU can lose it** when the installer runs, because systemd reads its settings again (`systemctl daemon-reload`). They get
it back when they're restarted, so run the installer when they may be.

hostguard doesn't change anybody else's firewall rules. With VLAN interfaces, it also changes these settings of the kernel:

| Setting | New value | Holds for |
|---|---|---|
| `net.ipv4.conf.<interface>.arp_ignore` | 1 | each VLAN interface |
| `net.ipv4.conf.<interface>.arp_announce` | 2 | each VLAN interface |
| `net.ipv4.neigh.default.gc_thresh2`<br>`net.ipv6.neigh.default.gc_thresh2` | 32768 (usually 512) | **the whole host and all of its containers** |
| `net.ipv4.neigh.default.gc_thresh3`<br>`net.ipv6.neigh.default.gc_thresh3` | 65536 (usually 1024) | **the whole host and all of its containers** |

The last four are how many neighbors the kernel remembers. With the usual limits, a single device on a VLAN can use them up, and then the host
and its containers can't reach anybody new. The new ones can take up to 50 MB of memory for IPv4 and as much for IPv6. Higher limits of yours
stay. hostguard puts the old ones back when you stop or uninstall it. If you don't want it to touch them, set `raise_neighbor_limits = false` in
`/etc/panoptes/hostguard.toml`, above any `[worker]`, and restart it:

```sh
sudo panoptes-hostguard check && sudo systemctl restart panoptes-hostguard
```

## 8. Add the eye

The first page of the web UI leads you through this and the next steps. Later, it's under **Settings**: add a site, and then an eye. You get the
exact commands, with a token that works once and for an hour. They look like this, and run in the
directory `eye-host` on the eye's host:

```sh
docker compose -f eye.yaml run --rm eye enroll --server https://192.0.2.10:8444 --token panoptes1_... --name eye-office
docker compose -f eye.yaml --profile eye up -d
```

The eye is online within seconds, and doesn't send anything to your network yet.

**Are there devices that must be left alone?** Add them as exclusions now, because the eye starts as soon as it has a range. It never sends
anything to an excluded address. You can add more at any time. **Within 10 seconds, nothing goes there any more,** also if a sweep is underway.
There's one exception: an eye that can't reach the central services goes by what it last heard from them, until 10 seconds after it's back.

Under **Settings > Ranges**, add one network you own, such as `192.0.2.0/24`. Check the settings before
you save. The eye starts right away. Look for the first devices after a minute or two.

| | On the eye's own network | Through a router |
|---|---|---|
| It needs | its interface | an IPv4 address that always answers |
| Every 30 minutes | It sweeps IPv4 addresses and asks IPv6 hosts to answer. | It pings all addresses, and tries TCP ports 22, 80, 443, 445, 3389 and 8080 where nothing replies. |
| More often | It listens all the time, checks known hosts every 5 minutes, and asks for services and names every 15. | |
| Limit | 100 packets a second per interface: **Packets a second** on each range. Together, ranges share the highest one there. | 1,000 packets a second for all of them: **Packets a second to those networks** under **Settings > Eyes** |

Both use reverse DNS. The intervals and **Ports to try** are on the range. SNMP, discovery of network gear and [worker scans](#9-add-a-worker)
have separate limits.

**Your router knows your other networks.** Once you've added it under **Settings > Network gear**, those that no
range has are listed under **Settings > Ranges**, with everything filled in. Nothing is sent to them before you
add them. Look at each before you do: one can lead to your internet provider. IPv6 networks aren't listed.

**New devices behind a router** are found by its ARP cache, which the eye reads every minute, and every five minutes on a router with more than
1,000 entries or a slow one. A router with 250 entries gets about 1,600 questions an hour from that. These settings go into the `.env` next to the
eye's compose file, for all that this eye reads. Start the eye anew afterwards:

| If reading is too much for | Set |
|---|---|
| your routers | `PANOPTES_ROUTERS_EVERY_MINUTE=0` for every five minutes. For a single one, set the interval in its form. |
| your switches | `PANOPTES_SWITCH_ROWS=10` for 10 rows of a table at once, and not 25 |
| | `PANOPTES_SWITCH_TIMEOUT=4s` to wait longer before a switch is asked again, and not 2 seconds |
| | `PANOPTES_SWITCHES_AT_ONCE=1` for one switch after the other, and not up to 16 at the same time |

**An eye can also only listen.** Set everything in the form that has an interval to never, for every range on
that interface, and untick the lookup of names, which asks your DNS servers. From then on, the eye sends just
one thing there: which multicast groups it wants to hear (IGMP and MLD). It only finds devices that say something to everybody then.

**The central host asks DNS for a name in one place:** when somebody is about to reserve a single address on a range's page. That goes to the DNS
servers that the central host itself is set up with, not to the eye's. If those are your provider's or public ones, they get to see that address, so
give the host your own.

## 9. Add a worker

A worker finds out what runs on the devices: it connects to their ports, and reads what the services there say about themselves. It never tries a
password, and changes nothing. It can run on the central host, on an eye's host, or on any other that reaches the devices.

**First, exclude what can't take that:** old printers, industrial controllers and medical devices. Add them under **Settings** as exclusions. That
also stops a scan that's running, within about a minute. **Controllers have stopped at a single request, so exclude every controller, whatever its
port.** Panoptes only listens on the ports of those that it recognizes, and some are built on Windows and look like any other computer.

What it sends to each device once a day:

| | |
|---|---|
| Connections | about 1,300 TCP ports that services are usually on, those that were open in the last 30 days, and up to 64 that the device announces. That's about 1,400 a day. |
| UDP | 6 services |
| Open ports that say nothing | a harmless question, mostly `GET /`, and then the start of a TLS connection. On the usual ports of printers, controllers and medical devices, it only listens. |
| Model, serial number and firmware | a question to devices that answer it to anybody: Hue bridges, UniFi consoles, Roku, Sonos, Shelly, WLED, printers over IPP, and cameras with ONVIF's `GetDeviceInformation` |
| Computers, servers and storage, once a month | five more questions to a silent port, such as whether it's PostgreSQL or Redis |

None of these has a login or a password. Windows' file sharing and remote desktop, PostgreSQL, Redis and cameras may note an attempt in their
logs. Known machines and medical devices aren't asked for their model or the like, and nobody takes pictures of them. A new device gets a scan right away and another after 15 minutes. **Scan now**
does all of it but the pictures of screens and cameras.

**It also asks one or two addresses that nobody has,** in the network of each device, to find out what a router or a firewall answers in place
of others. If you have a honeypot, or something that raises an alarm when somebody connects to an unused address, exclude it. If a router
redirects DNS to a server of your own, such as a Pi-hole, and its port is missing, press **This device really has it** on its page, under
**Services**.

**It never connects to an address on the internet.** If you have public addresses, add their networks under **Settings > Ranges**, as ranges
or as networks you own. Public IPv6 addresses on the worker's own network are scanned without that. What it sends there can't get past your
router.

**To make it slower,** set these and repeat the command that started it:

| Setting | Default | Where |
|---|---|---|
| `PANOPTES_WORKER_RATE` | 500 connections and probes a second for each worker | the worker's `.env` |
| `PANOPTES_WORKER_JOBS` | four devices at a time | the worker's `.env` |
| `PANOPTES_ENRICH_ROUTED_RATE` | 30 connections a second through routers, for each address space. A small router can run out of room to track them. | `deploy/compose/.env` on the central host, with `docker compose -f deploy/compose/compose.yaml up -d` |

**On a host with VLAN interfaces, tell hostguard what the worker may reach.** Until then, that's
nothing on the VLANs. Take a copy of `hostguard.example.toml`, put your interfaces and addresses
into it, above all in the section `[worker]`, and install it:

```sh
sudo ./install.sh --config hostguard.toml
```

**Only root on that host can change this list.** The web UI says what to add if a range isn't in it. `sudo panoptes-hostguard status` shows which
networks those are right now.

If hostguard's rules are ever missing, the worker goes on, and then reaches every network that the host does. What you've excluded still holds.
After 5 minutes, you get an urgent alert. If you take hostguard off with `--purge` and install it again, start the worker again too.

**If a worker should do nothing without those rules,** write this into `.env` before you start it: into
`deploy/compose/.env` on the central host, and on any other next to `enrichment.yaml`. If it runs already, use the command that started it once more.

```sh
PANOPTES_WORKER_NEEDS_GUARD=true
```

Such a worker stops within 10 seconds when hostguard says that its rules are gone, and within 40 if hostguard itself has stopped.

Then add the worker in the web UI, under **Settings**, and choose the address spaces that it's
for. That gives you two commands for the directory `eye-host`. On the central host, run these in the directory `panoptes` instead, and
`upgrade.sh` updates the worker too. Between them, add `worker` to `COMPOSE_PROFILES` in `deploy/compose/.env`, such as `search,worker`:

```sh
docker compose -f deploy/compose/compose.yaml run --rm worker enroll --server https://192.0.2.10:8444 --token panoptes1_...
docker compose -f deploy/compose/compose.yaml up -d --wait
```

On another host, run these in the directory `eye-host`. If you've built the images yourself, bring
`ghcr.io/melonsmasher/panoptes-worker:dev` along as in step 6:

```sh
docker compose -f enrichment.yaml run --rm worker enroll --server https://192.0.2.10:8444 --token panoptes1_...
docker compose -f enrichment.yaml --profile worker up -d
```

The first devices show what runs on them within a few minutes.

**Screenshots** of the devices' web pages, and the text in them, are one more profile:
`screenshots`. Add it to `COMPOSE_PROFILES`, or start the worker with `--profile worker --profile
screenshots`. On another host, that takes the images `panoptes-browser` and `panoptes-ocr`, and the
directory `seccomp` next to `enrichment.yaml`. Up to three pages of each device get a picture once a day, and each can open 400 connections at most.

The browser is cut off from every network, and only works if its sandbox does.

If screenshots are missing, run these in `eye-host` on a separate worker. For a worker started with
the central services, run them from the repository root with `-f deploy/compose/compose.yaml` instead.

```sh
docker compose -f enrichment.yaml --profile worker exec worker /app healthcheck
docker compose -f enrichment.yaml --profile screenshots ps -a
docker compose -f enrichment.yaml --profile screenshots logs browser
```

If Chromium can't start its sandbox, load the AppArmor profile that allows it, name it in `.env`, and start the browser again. On a worker's own
host, `apparmor-panoptes-browser` is in the directory `eye-host`, and `.env` is there too. Don't give the container more rights instead.

```sh
sudo install -m 0644 deploy/images/chromium/apparmor-panoptes-browser /etc/apparmor.d/panoptes-browser
sudo apparmor_parser -r /etc/apparmor.d/panoptes-browser
echo PANOPTES_BROWSER_APPARMOR=panoptes-browser >>deploy/compose/.env
```

If Docker reports `unable to apply apparmor profile`, the profile named in `.env` isn't loaded.

**Pictures of VNC screens** come with the same profile, once you set `PANOPTES_VNC_PICTURES=1` in `deploy/compose/.env` (it's
`0` by default) and run `docker compose -f deploy/compose/compose.yaml up -d`. An administrator has to allow them for each device, on its page,
under **Services**. Then there's one a day at most, with its text in the search. **A picture shows what's on somebody's screen at that moment.** If
VNC asks for a password, there's no picture, and none is ever tried.

Know this before you allow it for a device:

| Server | What a picture can do |
|---|---|
| x11vnc, as it's usually started | **It ends when a viewer leaves,** and so after the picture. With `-forever`, it stays. |
| x11vnc without `-shared`, while somebody watches | It lets nobody else in, so there's no picture. |
| TigerVNC and TightVNC, set to never share | **They disconnect whoever is watching.** |
| TigerVNC, TightVNC and QEMU otherwise | Nothing. |
| RealVNC and macOS | Not tested. They may ask the person at the screen. |

If VNC doesn't answer any more at the first scan after a look, nobody looks again until somebody has allowed it once more.

**Pictures of cameras** come with the same profile, once you set `PANOPTES_CAMERA_PICTURES=1` in `deploy/compose/.env` (it's `0`
by default) and run `docker compose -f deploy/compose/compose.yaml up -d`. They stay off until an administrator allows them: for
all cameras under **Settings > Workers**, or for one on its device's page. Then there's one a day at most, of each camera that
shows its video to anyone who asks. Panoptes never logs in.

Cameras that send JPEG need nothing else. For H.264 and H.265, it takes a decoder that you build yourself ([why](decisions/20261223-screenshots-cameras.md)),
in the directory with the source and with the plugin `docker buildx`:

```sh
docker build --pull --no-cache -f deploy/images/decoder/Dockerfile -t panoptes-decoder .
```

Then add `decoder` to `COMPOSE_PROFILES`, or start the worker with `--profile decoder` too. Without the image,
Compose starts nothing. If the worker is on another host, copy it there:

```sh
docker save panoptes-decoder | ssh worker.example docker load
```

**Rebuild the decoder after each upgrade and once a month** to get ffmpeg fixes. Copy it to the worker again, and repeat the worker's `up -d` command
with the decoder profile.

The build needs the internet, and the decoder itself never does. It downloads these, over HTTPS or signed by Debian, and tells
nobody anything about your network:

| From | What | Checked by |
|---|---|---|
| Docker Hub (`docker.io`) | The images of Go and Debian that it's built with, and Docker's own syntax for the recipe | The digest in the recipe |
| `proxy.golang.org`, `sum.golang.org` | The Go libraries of Panoptes | The checksums in `go.sum` |
| `deb.debian.org` | ffmpeg's source, a compiler, and Debian's updates | Debian's signature |

If a camera has no picture, its device's page says why.

**When you stop pictures of a screen or camera**, the picture and its text disappear from the device's page as soon as the
change is saved. If indexing is behind, the old text can still be found until the index catches up. The file is removed after an hour or more.

Screenshots aren't part of a backup, but the text that was read from the current ones is.

### A worker for each site

If one address space spans several sites, add a worker on a host at each, and choose its sites under **Settings → Workers**. From then on:

- A site with a worker of its own is only scanned by that one. All others are scanned by workers without sites.
- An address is at the site of the smallest range that has it. If none does, it's where an eye or a router has seen it.
- If a site's own worker is away, its devices wait for an hour. Then workers without sites scan them. Another site's worker never does.

If a worker's hostguard only lets it into networks at some of several sites, you needn't choose anything: it's for those sites by itself, and follows
when you open or close networks there. That takes a range for each of these networks. Networks at a site that none of its
own workers gets into are scanned by those without sites, also if a hostguard closes them on purpose, unless they're excluded. Once you choose its sites yourself, they stay like that.

Until a worker has this version, its sites don't count, and the page says so. If you change its sites, it needs no new enrollment, and scans that
it has begun are ended.

A device with an address at each of two sites is scanned at the one that its page names, and only at the addresses there.

If the worker's host shouldn't let it anywhere else either, **Firewall guard** at the worker has the sections for hostguard to copy. Without them the
worker scans all the same, unless you've set `PANOPTES_WORKER_NEEDS_GUARD=true`.

## 10. Look for known vulnerabilities

Panoptes can compare the versions that the worker finds with public data about vulnerabilities. It fetches nothing until you turn that on:

```sh
deploy/compose/setup.sh --vulnerabilities
docker compose -f deploy/compose/compose.yaml up -d --wait
```

Only the service `vulndata` connects to the internet for this, and only to `services.nvd.nist.gov`,
`www.cisa.gov`, `epss.empiricalsecurity.com` and `endoflife.date`, on port 443. It sends nothing about your network.

The first load takes a while, and goes on where it stopped if you interrupt it. With a
[key from the NVD](https://nvd.nist.gov/developers/request-an-api-key) it's faster: put that into `deploy/compose/secrets/nvd_key`, and start
`vulndata` again.

A match only means that the version is one with that vulnerability. Nobody has tested it.

**A reverse proxy can answer for another machine.** When Panoptes can tell, it marks the vulnerability as possible. HAProxy, and Traefik without TLS
or with a certificate of your own, can pass on a page without a trace. The software behind them can look like the proxy's own then.

## Later

**Add your switches.** Then you can see which port a device is on: [Adding your first
switch](first-switch.md). If you have 50 or more, read [this](large-networks.md) first. If NetDisco reads them now, [Panoptes can take them over](netdisco.md).

**Get told.** Add a chat, a mailbox or a program of yours under **Monitor > Channels**. That alone doesn't alert anybody yet: under **Monitor >
Alerts**, choose what goes there. *New device*, *Unknown DHCP server*, *IP address conflict* and *Eye offline* are a good start.

**Look after it.** [Keeping Panoptes running](operations.md) is about backups, upgrades, disk space,
and what to look at when something's wrong.

**Upgrade.** This gets the newest version, makes a backup and starts it:

```sh
deploy/compose/upgrade.sh
```

Then upgrade the eyes, and the workers last. On each host, repeat step 6 in the same directory as before, which keeps your settings,
and run this in `eye-host`, without options or a token:

```sh
sudo ./install.sh                                              # an eye's host, or a worker's with VLAN interfaces
docker compose -f eye.yaml --profile eye pull                  # leave this out if you build the images yourself
docker compose -f eye.yaml --profile eye up -d
```

For a separate worker, use `enrichment.yaml` and `--profile worker` with its other profiles.
`upgrade.sh` already updates workers started with the central services.

**Change the address or the names.** Run `setup.sh` with the new ones, and then `docker compose -f
deploy/compose/compose.yaml up -d --force-recreate`. After a new address, every eye and every worker has to
enroll again. In the web UI, **Give it new keys** next to each shows the commands.

**Other settings** are listed at the top of `deploy/compose/compose.yaml`.

**Remove it.** Run only the commands for the projects you started. Use `eye-host` for the eye,
separate worker and hostguard, and the repository root for the central services. **The central command
deletes the local database and the record of deleted devices.** An older backup can then bring those
devices back. If you use your own OpenSearch, its indices stay there.

```sh
docker compose -f eye.yaml --profile '*' down --volumes                     # on an eye's host
docker compose -f enrichment.yaml --profile '*' down --volumes              # on a worker's host
docker compose -f deploy/compose/compose.yaml --profile '*' down --volumes  # on the central host
sudo ./install.sh uninstall --purge                                         # on an eye's host
```

Backups, images and the source directory remain. Protect or securely dispose of `deploy/compose/.env`
and `deploy/compose/secrets/`, which contain passwords and keys.

Remove these too if you've made them: `/etc/sysctl.d/99-panoptes.conf`, `/etc/apparmor.d/panoptes-browser`, the
VLAN interfaces, and the line for backups in the crontab.

## If something doesn't work

| What you see | What to do |
|---|---|
| Anything that you can't explain | `docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor` says what needs attention. |
| `up` fails, or a service isn't healthy | `docker compose -f deploy/compose/compose.yaml logs <service>` says why. |
| `port is already allocated` | Something else uses the port. Set `PANOPTES_UI_PORT`, `PANOPTES_ENROLL_PORT` or `PANOPTES_NATS_PORT` in `deploy/compose/.env`. |
| `cannot assign requested address` | The address that you gave `setup.sh` isn't one of this host's. Run it again with the right one. |
| `all predefined address pools have been fully subnetted` | Docker has no addresses left for new networks. Remove those that nobody uses, or give Docker more with `default-address-pools` in `/etc/docker/daemon.json`. |
| NATS isn't healthy, and its log says `permission denied` | `chmod -R a+rX deploy/compose/nats` lets the containers read their settings. The source was fetched with a strict `umask`. |
| OpenSearch stops by itself | Check `vm.max_map_count` (step 2), and that there's enough memory. `OPENSEARCH_HEAP` in `.env` makes it use less. |
| `upgrade.sh` stops with `No such image` | Run it again. It gets a version of itself that can go on from there. What was running still is. |
| The setup code doesn't work | It's a new one after every restart. Look at the log again, and take the last one. |
| The eye's container doesn't start, or `bind source path does not exist: /var/lib/panoptes-hostguard` | hostguard isn't on that host yet. Do step 7 first. |
| No devices appear in search | Check that search is [on](operations.md#turning-search-on-or-off). Under **Settings > Ranges**, check that the range belongs to this eye and uses the right interface. An eye that only listens has to wait for traffic. |
| The eye is online, but collects nothing | Its page in the web UI says why. `docker compose -f eye.yaml logs eye` on its host says more. |
| `interface ... isn't guarded` | hostguard doesn't know the interface of that range. Add it to `/etc/panoptes/hostguard.toml`, as a VLAN interface or as a management interface, and run `sudo ./install.sh` (step 7). |
| The host takes two minutes to start, or `systemd-networkd-wait-online` fails | The card below the VLANs waits for a router. Give it the two lines from the example in step 7. |
| Nothing shows what runs on it | The device's page says why it isn't scanned. The usual reason is that no worker is for its address space. |
| A device's page says that the worker connected to nothing | It says why next to it, such as the worker's own settings (`PANOPTES_WORKER_NEVER`). **Scan now** tries again. |
| A device has a port that isn't among its services | Under **Services**, its page says so if something in between may be answering there (step 9). |
| A range says that its anchor is in a network of containers | Docker took that network for itself on the eye's host. Set `default-address-pools` in `/etc/docker/daemon.json` to one that you don't use, restart Docker, and make that Docker network anew. |
| The worker finds nothing on a VLAN | hostguard doesn't let it there. The section `[worker]` of its configuration has to name the interface (step 9). |
| The eye finds nothing on a VLAN | Check that the interface has an address in that network, and that `ping` reaches a host there from the eye's host. |
