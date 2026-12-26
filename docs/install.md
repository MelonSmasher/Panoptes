# Installing Panoptes

This gets you from nothing to the web UI on one host, and then to a first eye that finds
devices. The images come from GitHub's registry, `ghcr.io`.

There are two parts:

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

Behind an ingress or another reverse proxy, port 443 alone can do, for eyes too: [Everything through one port](operations.md#everything-through-one-port).

On Ubuntu Server 24.04, this installs all of it, on the central host and on an eye's:

```sh
sudo apt install docker.io docker-compose-v2 git openssl nftables
```

For other systems, see [Docker's instructions](https://docs.docker.com/engine/install/).

**At first, only root may use Docker.** This allows it to your user too, on the host where you run it, from the
next time you log in:

```sh
sudo usermod -aG docker "$USER"
```

Whoever may use Docker can do anything on that host that root can. If you don't want that, run everything
here as root (`sudo -i`), from step 1 on. `sudo` in front of `docker` alone isn't enough, because the scripts
use Docker too.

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

Add `--name panoptes.example` if this host has a DNS name that you'll use. You can repeat it.

It writes the settings to `deploy/compose/.env`, and passwords, a private certificate authority
and certificates to `deploy/compose/secrets/`. You can run it again at any time: it only adds
what's missing.

If it says that OpenSearch needs a higher `vm.max_map_count`, set that now:

```sh
echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-panoptes.conf
sudo sysctl --system
```

On a small host, `setup.sh --no-search` leaves OpenSearch out. Then the web UI can't search,
which is most of what it's for. You can [turn it on later](operations.md#turning-search-on-or-off).

## 3. Build the images, if you want to

Step 4 downloads any missing images, so there's nothing to do here. To build them from the source instead, which takes a few
minutes the first time and the plugin `docker buildx` (`docker-buildx` on Ubuntu):

```sh
PANOPTES_RELEASE=$(git describe --tags --always) docker buildx bake -f deploy/images/docker-bake.hcl
```

The first part is what the web UI says about which version this is, at the bottom of the settings' menu.

## 4. Start it

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
```

The command returns once everything is healthy, after about a minute.

## 5. Sign in

A new installation has no users. Whoever has its setup code creates the first one, so the code
is only in the server's log:

```sh
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443`. Your browser doesn't know the certificate authority that
`setup.sh` made, and warns you. Either accept that for this site, or import
`deploy/compose/secrets/ca/ca.crt` into the browser as an authority for websites.

Enter the code, and choose a name for your organization, a user name and a password.

**Make a backup now.** It has the keys that every eye depends on. This makes one encrypted file, and
shows the key that opens it:

```sh
deploy/compose/backup.sh
```

Write the key down, and copy the file from `deploy/compose/backups/` to another machine. [Keeping
Panoptes running](operations.md) has more about backups, and how to make one every night.

## 6. Get what an eye's host needs

Run this on the eye's host, also if that's the central one, in any directory:

```sh
docker create --pull always --name eye-host ghcr.io/melonsmasher/panoptes-eye-host:dev -
docker cp eye-host:/eye-host .
docker rm eye-host
cd eye-host
```

That makes the directory `eye-host`, with the host firewall guard, its installer, and the Compose files of the eye and of a
worker. Steps 7 and 8 run in there. Nothing has started yet: the image only carries these files.

If you've built the images yourself, or that host doesn't get to the internet, bring them along from the central host first, and
leave out `--pull always`:

```sh
docker save ghcr.io/melonsmasher/panoptes-eye-host:dev ghcr.io/melonsmasher/panoptes-eye:dev | ssh eye.example docker load
```

## 7. Prepare the eye's host

An eye finds the most on networks that its host has an interface on. To give it several VLANs,
configure a VLAN interface for each on the host, with netplan or systemd-networkd:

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

`sudo netplan apply` turns it on. Don't leave out the two lines below `eno2`, unless the card is set up elsewhere
already. Otherwise the host waits two minutes for the network every time it starts, and nobody can log in over SSH
until then.

A host with a leg in every VLAN could connect them all to each other. **hostguard** is a small
service that prevents that, with firewall rules of its own. The eye collects nothing unless it's
running.

On the eye's host, in the directory `eye-host`, name each VLAN interface with an address:

```sh
sudo ./install.sh --vlan vlan10 --vlan vlan20
```

If the eye only looks at the network that you manage the host through, there's nothing to
separate:

```sh
sudo ./install.sh --no-vlans
```

The eye can look at the network that the default route uses too, without any option. If the host has more
cards without VLANs, such as one for management and one for the internet, name them all, or the eye collects
nothing on the others: `--management eno1 --management eno3`.

It checks everything first, and stops if the rules would lock you out. `sudo
panoptes-hostguard status` says whether the guard is in place.

**To add an interface later,** write it into `/etc/panoptes/hostguard.toml`, and run `sudo ./install.sh` without
options.

> **If you've turned off `panoptes-hostguard` at startup:** this guide said so for a while, because it could keep
> SSH from starting. That's fixed. Run `sudo ./install.sh` of the newest version, and then `sudo systemctl enable
> panoptes-hostguard`.

Two things to know on a host that also does other work:

- **Containers that use a GPU.** To add its service, the installer has systemd read its settings
  again (`systemctl daemon-reload`), as installing almost any package with a service does. On some
  hosts, containers that are running lose their GPU then, until they're restarted. NVIDIA's
  documentation of its Container Toolkit has more on that. If you can't rule it out, run the
  installer when those containers may be restarted.
- **When the host starts,** its network and Docker wait for hostguard, so that nothing connects the
  VLANs before the rules are there. That takes well under a second. Should hostguard hang, they go on
  without it after a while, and the eye collects nothing until it's in place.

hostguard adds a table of its own to the host's firewall. It doesn't change anybody else's rules,
and with `--no-vlans` and no worker there's nothing in it that blocks anything. With VLAN interfaces, it
also changes these settings of the kernel:

| Setting | New value | Holds for | Why |
|---|---|---|---|
| `net.ipv4.conf.<interface>.arp_ignore` | 1 | each VLAN interface | Devices on a VLAN don't learn the host's other addresses. |
| `net.ipv4.conf.<interface>.arp_announce` | 2 | each VLAN interface | The same. |
| `net.ipv4.neigh.default.gc_thresh2`<br>`net.ipv6.neigh.default.gc_thresh2` | 32768 (usually 512) | **the whole host and all of its containers** | See below. |
| `net.ipv4.neigh.default.gc_thresh3`<br>`net.ipv6.neigh.default.gc_thresh3` | 65536 (usually 1024) | **the whole host and all of its containers** | See below. |

The last four are how many neighbors the kernel remembers, on all networks together. With the usual limits,
a single device on a VLAN can use them up with addresses that it makes up. Then the host and its
containers can't reach anybody new, on any network. More room does no harm, but it can take memory: up to
50 MB for IPv4 and as much for IPv6 if somebody does fill it up. With a few hundred neighbors, it's next to
nothing. hostguard only raises these limits. If yours are higher, they stay.

`sudo panoptes-hostguard status` shows the limits, and what they were before. hostguard puts them back when
you stop or uninstall it, except for any that somebody has changed since. If it's only restarted, they stay
raised. If you don't want it to touch them, set `raise_neighbor_limits = false` in
`/etc/panoptes/hostguard.toml`, above any `[worker]`, and restart it:

```sh
sudo panoptes-hostguard check && sudo systemctl restart panoptes-hostguard
```

The rules hold without them too. `status` then says what a device on a VLAN can do.

## 8. Add the eye

As long as nothing was found yet, the first page of the web UI leads you through this and the next steps: a site, an eye, what the
eye looks at, and your switches. The same is under **Settings**: add a site, and then an eye. That gives you the exact
commands, with a token that works once and for an hour. They look like this, and run in the
directory `eye-host` on the eye's host:

```sh
docker compose -f eye.yaml run --rm eye enroll --server https://192.0.2.10:8444 --token panoptes1_... --name eye-office
docker compose -f eye.yaml --profile eye up -d
```

The eye is online within seconds, and doesn't send anything to your network yet.

**Are there devices that must be left alone?** Add them as exclusions now, because the eye starts as
soon as it has a range. It never sends anything to an excluded address. It still hears what a device
there says to everybody. You can add more at any time. **Within 10 seconds, nothing goes there any more,**
also if a sweep is underway. Usually it takes less than one. An eye that was off knows before it sends
anything. There's one exception: an eye that can't reach the central services goes by what it last heard
from them, until 10 seconds after it's back.

Under **Settings > Ranges**, add one network you own, such as `192.0.2.0/24`. Check the settings before
you save. The eye starts right away. Both kinds of range use reverse DNS by default.

- **On the eye's own network**, choose its interface. By default the eye listens continuously. It sweeps IPv4 addresses
  and asks IPv6 hosts to answer every 30 minutes. It checks known hosts and reads the host's neighbor table
  every 5 minutes. It asks for services and names every 15 minutes. The default limit is 100 packets a second
  per interface. Set **Packets a second** on each range. Each keeps its own limit and together they share
  the highest one on that interface.
- **Through a router**, give an IPv4 address that always answers. Every 30 minutes the eye pings addresses
  in the range. Where a ping gets no reply, it tries TCP ports 22, 80, 443, 445, 3389 and 8080 in order
  until one answers. Change **Ports to try** in the range. The eye allows 1,000 packets a second by default
  across all its routed sweeps, including retries. Edit **Packets a second to those networks** under
  **Settings > Eyes** to lower it.

Change the intervals on the range. SNMP, discovery of network gear and [worker scans](#9-add-a-worker)
have separate limits. If search is on, look for the first devices there after a minute or two.

**Your router knows your other networks.** Once you've added it under **Settings > Network gear**, those that no
range has are listed under **Settings > Ranges**, with everything filled in. Nothing is sent to them before you
add them. The network on the way to your internet provider isn't offered. If the router doesn't say which one
that is, none is ticked, so look at each before you add it. IPv6 networks aren't listed.

**New devices behind a router** are found by its ARP cache, which the eye reads every minute. That's for routers
only: a device that has the **address that always answers** in a range's form, or that knows several hosts in more than one of its
networks. Switches and access points are read every five minutes, and so is a router with more than 1,000
entries, or one that usually takes longer than a second. Its entry under **Settings > Network gear** says so then, under **Reading details**.

A reading every minute means more questions to the router. In a simulation, all tables together, a router
with 250 entries got 1,600 of them an hour instead of 400, and one with 1,000 entries 5,200 instead of 1,100.
If that's too much for yours, put `PANOPTES_ROUTERS_EVERY_MINUTE=0` into the `.env` next to the eye's compose
file, and start the eye anew: then it's every five minutes for all of them. For a single router, set the
interval in its form.

**If reading is too much for your switches,** three more settings go into the same `.env`, for all the switches
that this eye reads. `PANOPTES_SWITCH_ROWS=10` asks for 10 rows of a table at once, and not 25.
`PANOPTES_SWITCH_TIMEOUT=4s` waits longer for a slow switch before it's asked again, and not 2 seconds.
`PANOPTES_SWITCHES_AT_ONCE=1` reads one switch after the other, and not up to 16 at the same time. Start the eye
anew afterwards.

**An eye can also only listen.** Set everything in the form that has an interval to never, for every range on
that interface, and untick the lookup of names, which asks your DNS servers. From then on, the eye sends just
one thing there: which multicast groups it wants to hear (IGMP and MLD), because switches wouldn't pass those
on to it otherwise. It finds less that way: only devices that say something to everybody. And a service goes
when its last announcement runs out, often after an hour, because the eye doesn't ask whether it's still
there.

**The central host asks DNS for a name in one place:** when somebody is about to reserve a single address on a range's page,
Panoptes shows what DNS calls it. That goes to the DNS servers that the central host itself is set up with, not to the eye's. If
those are your provider's or public ones, they get to see that address, so give the host your own.

## 9. Add a worker

The eyes find devices, and a worker finds out what runs on them: it connects to their ports, and
reads what the services there say about themselves. It never tries a password, and changes nothing.
Windows' file sharing and remote desktop only give their name and version to somebody who begins to sign in, so
it begins, and hangs up after that first answer, before it would have to say who it is. Some programs note that in
their log as a login that was broken off.
A worker can run on the central host, on an eye's host, or
on any other that reaches the devices.

If a device gives itself away, by its web page or by what it announces, the worker asks it one more thing, once a
day at most, unless you press **Scan now**: its model, serial number and firmware. That's for Hue bridges, UniFi consoles, Roku, Sonos, Shelly and WLED. Printers say
the same over IPP on port 631, along with how much toner is left and how many pages they have printed. Nothing is printed for that. This has only been
tried with CUPS's sample printer so far, and not with a real one. They all answer that to anybody, without a login. One that wants a login for it is never asked again. Machines
and medical devices aren't asked at all. Nor is a device that could still turn out to be one: because its scan was cut
short, because one of its addresses is excluded, in dispute or couldn't be reached, or because nobody knows yet what it is.
Nobody takes pictures of machines and medical devices either, or of their web pages, whatever has been allowed.

Cameras that announce ONVIF or RTSP, serve RTSP beside a web port, or show a camera web page are asked their maker,
model, firmware and serial number with ONVIF's read-only `GetDeviceInformation` request. No login or password is sent.
Many cameras refuse that request without a login; they are not asked again, though a camera may log that one attempt.
Something else that serves RTSP beside a web port, such as a video recorder or media server, can get that question too.
This has not been tried with a real camera yet.

Some services say nothing until they hear their own language. On devices that are certainly computers, servers or
storage, a port that has said nothing gets five more questions, once a month: whether it's PostgreSQL, Redis, a media
server, file sharing or Remote Desktop. None of them has a login or a password. PostgreSQL and Redis may write a line
into their logs for that.

Some medical devices and machine controls are built on Windows, and look like any other computer. If Panoptes doesn't know
their maker, it can take one for a computer and ask it these questions. **Exclude every such device under Settings,** or
choose another type for it on its page: only what's a computer, a server or storage is asked.

**First, exclude what can't take that.** Some devices do badly when somebody connects to all of
their ports, such as old printers and industrial controllers. Add them under **Settings** as
exclusions. An exclusion also stops a scan that's running, within about a minute. So does cancelling a scan on the device's page.

It never connects to an address on the internet, such as that of your provider's router, which your own
router knows. If you have public addresses, add their networks under **Settings > Ranges**, as ranges
or as networks you own.

**Public IPv6 addresses on your own network** are scanned without that, if the worker is on the same network
as they are. Any device can claim to have somebody else's address, so what the worker sends there can't get
past your router: it carries a hop limit that ends at the first one. If the worker is behind a router, or
nothing comes of it for another reason, add your IPv6 network as one you own.

Once a day, it tries about 1,300 TCP ports that services are usually on, and asks for 6 services over UDP. It
also tries the TCP ports that were open on the device in the last 30 days, and up to 64 that the device
announces.

By default each worker starts up to 500 connections and probes a second across four devices at a time.
Set `PANOPTES_WORKER_RATE` and `PANOPTES_WORKER_JOBS` in the worker's `.env` to change those limits.

**Through a router**, workers share a further limit of 30 connections a second per address space.
A small router can run out of room to track them. To lower that limit, set `PANOPTES_ENRICH_ROUTED_RATE`
in `deploy/compose/.env` on the central host and run `docker compose -f deploy/compose/compose.yaml up -d`.

A scan takes about half a minute for a device that answers, and some minutes for one that doesn't. When a device
is new or you ask for a scan, about 100 of the most common ports come first, and what's open there is on the
page within seconds.

A new device is scanned before all others that are due, and the worker keeps one of its places free for it (it
has four). Only what you ask for yourself comes first. If more than 30 new devices turn up in a network at
once, or new ones keep coming for hours, the next ones wait their turn, and you get an alert: something may be
making them up.

**What a device gets in an ordinary week,** with one scan a day. It was counted with a made-up device that has SSH and two web
servers:

| | Each day | In a week |
|---|---|---|
| Connections over TCP, nearly all to closed ports | about 1,400 | about 9,600 |
| Of those, to a web server | 4, or 8 with TLS. Twice that if its answer is compared, see below. | 28 or 56 |
| Services asked over UDP | 6 | 42 |
| Questions for its model and the like | each that fits, once | 7 of each |
| Web pages opened by a browser, if you want screenshots | 3, or up to 6 if some don't load. Each can open 400 connections at most, so the ceiling is 2,400 more a day. | 21 |
| Pictures of a VNC screen or a camera, if somebody has allowed them | 1 of each, for 2 screens and 2 cameras at most | 7 of each |

A device that's new, or has another address, gets a scan right away, and a new one gets another after 15 minutes. If you set a
device to be scanned every hour, the first three lines are 24 times as much. The questions and pictures stay as they are.
**Scan now** gets all of it but the pictures of screens and cameras.

To find out what an open port is for, the worker first listens. If the service says nothing by itself,
it gets a harmless question, mostly an HTTP request (`GET /`) and then the start of a TLS connection. On
the ports that printers, controllers and medical devices usually have, the worker only listens. But a
controller on port 4000 (Emerson ROC Plus) or 19999 (DNP3 with security), where it's nearly always
something else that listens, or on a port that somebody has chosen for it, does get that HTTP request.
Controllers have stopped at one. **So exclude every controller, whatever its port.** If every TCP port is tried,
that matters even more: a controller that refuses its own port in every scan before that, because somebody else is connected to
it, isn't recognized, and all of its ports get tried.

**It also asks one or two addresses that nobody has,** in the network of each device that it scans. Many routers and
firewalls answer some ports for every address behind them, such as a router that redirects all DNS to itself. If such an
address gives the same answer as the device, the port isn't counted as the device's, and its page says so. These are
addresses that an eye has swept lately and where nothing has ever been heard, or the network's own, such as 198.51.100.0.
They vary from scan to scan in IPv4. A scan asks each of them for the few ports that are often answered like that, out of
those that it found open: usually 3 to 5. If you have a honeypot, or something that raises an alarm when somebody
connects to an unused address, exclude it. Exclusions hold for these addresses as well.

**Where the router redirects DNS to a server of your own,** such as a Pi-hole, every address gives that server's answer. It
keeps its port if DHCP or the router names it as DNS server on a network that an eye is on. Otherwise, press **This device
really has it** on its page, under **Services**.

**On a host with VLAN interfaces, tell hostguard what the worker may reach.** Until then, that's
nothing on the VLANs. Take a copy of `hostguard.example.toml`, put your interfaces and addresses
into it, above all in the section `[worker]`, and install it:

```sh
sudo ./install.sh --config hostguard.toml
```

**Only root on that host can change this list.** The web UI says if a range isn't in it, and what to add, but it
can't add it. If somebody took over the central host, they could send the worker anywhere that hostguard lets
it, and nowhere else. `sudo panoptes-hostguard status` shows which networks those are right now.

If hostguard's rules are ever missing, the worker goes on, and then reaches every network that the host
does. What you've excluded still holds. The worker's page says so, and its log. After 5 minutes, you get an
urgent alert. To see what's wrong, run `sudo panoptes-hostguard status` on that host. If you take hostguard off
with `--purge` and install it again, start the worker again too, or it goes on without looking.

**If a worker should do nothing without those rules,** write this into `.env` before you start it, further down: into
`deploy/compose/.env` on the central host, and on any other next to `enrichment.yaml`.

```sh
PANOPTES_WORKER_NEEDS_GUARD=true
```

If it runs already, use the command that started it once more. Such a worker stops within 10 seconds when hostguard says that its rules are gone,
and within 40 if hostguard itself has stopped. It connects to nothing until they're back and have a section `[worker]`. Its page says that it
waits, and why.

Then add the worker in the web UI, under **Settings**, and choose the address spaces that it's
for. That gives you a command with a token. On the central host, enroll it like this, add `worker`
to `COMPOSE_PROFILES` in `deploy/compose/.env`, and start it:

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
directory `seccomp` next to `enrichment.yaml`. Up to three pages of each device get a picture, once a
day, unless you press **Scan now**. Machines and medical devices get none.

The browser opens pages of devices that nobody knows, so it's cut off from every network, and it only
works if its sandbox does. Some systems, such as Ubuntu 24.04, restrict what that needs. There, load
the AppArmor profile once, and name it in `.env`:

```sh
sudo install -m 0644 deploy/images/chromium/apparmor-panoptes-browser /etc/apparmor.d/panoptes-browser
sudo apparmor_parser -r /etc/apparmor.d/panoptes-browser
echo PANOPTES_BROWSER_APPARMOR=panoptes-browser >>deploy/compose/.env
```

On a worker's own host, both are in the directory `eye-host`: `apparmor-panoptes-browser`, and `.env`, which you make there.

If screenshots are missing, run these in `eye-host` on a separate worker. For a worker started with
the central services, run them from the repository root with `-f deploy/compose/compose.yaml` instead.

```sh
docker compose -f enrichment.yaml --profile worker exec worker /app healthcheck
docker compose -f enrichment.yaml --profile screenshots ps -a
docker compose -f enrichment.yaml --profile screenshots logs browser
```

If Chromium can't start its sandbox, check that the AppArmor profile named in `.env` is loaded.
Docker reports `unable to apply apparmor profile` if it isn't.

Please don't get around it by giving the container more rights. Without the sandbox, a page that takes
over the browser has that much less in its way.

**Pictures of VNC screens** come with the same profile, once you set `PANOPTES_VNC_PICTURES=1` in `deploy/compose/.env` (it's
`0` by default) and run `docker compose -f deploy/compose/compose.yaml up -d`. Even then, they're only taken for devices where an
administrator has allowed them: on the device's page, under **Services**. Then there's one a day at most, with its text in the
search. If VNC asks for a password, there's no picture, and none is ever tried. The worker sends no key, pointer or clipboard. A
picture shows what's on somebody's screen at that moment, so ask yourself whether people have to know about that.

Know this before you allow it for a device:

| Server | What a picture can do |
|---|---|
| x11vnc, as it's usually started | **It ends when a viewer leaves,** and so after the picture. With `-forever`, it stays. |
| x11vnc without `-shared`, while somebody watches | It lets nobody else in, so there's no picture. |
| TigerVNC and TightVNC, set to never share | **They disconnect whoever is watching.** |
| TigerVNC, TightVNC and QEMU otherwise | Nothing. |
| RealVNC and macOS | Not tested. They may ask the person at the screen. |

These can't be told apart beforehand. If VNC doesn't answer any more at the first scan after a look, the device's page says so,
and nobody looks again until somebody has allowed it once more. If VNC starts asking for a password, Panoptes removes the picture.

**Pictures of cameras** come with the same profile, once you set `PANOPTES_CAMERA_PICTURES=1` in `deploy/compose/.env` (it's `0`
by default) and run `docker compose -f deploy/compose/compose.yaml up -d`. They stay off until an administrator allows them: for
all cameras under **Settings > Workers**, or for one on its device's page. Then there's one a day at most, of each camera that
shows its video to anyone who asks. Panoptes never logs in, and a camera that wants a login isn't asked again until somebody says
so.

Cameras that send JPEG need nothing else. Most send H.264 or H.265, and for those it takes a decoder. Panoptes doesn't come with
one, and [this is why](decisions/20261223-screenshots-cameras.md). You build it yourself, in the directory with the source. That
takes a few minutes and the plugin `docker buildx`:

```sh
docker build --pull --no-cache -f deploy/images/decoder/Dockerfile -t panoptes-decoder .
```

Then add `decoder` to `COMPOSE_PROFILES`, or start the worker with `--profile decoder` too. Build it first: without the image,
Compose starts nothing. If the worker is on another host, copy it there:

```sh
docker save panoptes-decoder | ssh worker.example docker load
```

Rebuild the decoder after each upgrade and once a month to get ffmpeg fixes. Copy the new image to
the worker again if needed. Repeat the worker's `up -d` command with the decoder profile enabled.

The build needs the internet, and the decoder itself never does. It downloads these, over HTTPS or signed by Debian, and tells
nobody anything about your network:

| From | What | Checked by |
|---|---|---|
| Docker Hub (`docker.io`) | The images of Go and Debian that it's built with, and Docker's own syntax for the recipe | The digest in the recipe |
| `proxy.golang.org`, `sum.golang.org` | The Go libraries of Panoptes | The checksums in `go.sum` |
| `deb.debian.org` | ffmpeg's source, a compiler, and Debian's updates | Debian's signature |

Debian's part is the newest at that moment, which is why building again helps. The rest only changes with a new version of Panoptes.

There's also no picture if a camera has its video at an address of its own and doesn't announce it. Panoptes asks for the one
that it announces over mDNS, or for `/`, and doesn't guess others. The device's page says which of these it is.

**When you stop pictures of a screen or camera**, the picture and its text disappear from the device's page as soon as the
change is saved. Search usually catches up in a few seconds. If indexing is behind, the old text can still be found until
the index catches up. Cleanup removes the file once the upload has expired and at least an hour has passed since Panoptes
accepted the picture. It checks every minute.

Screenshots aren't part of a backup, but the text that was read from the current ones is. After a
restore, they're taken again within a day.

### A worker for each site

If one address space spans several sites, a worker at each of them scans what's near it. Add a worker on a host at each site, and choose its
sites under **Settings → Workers**. From then on:

- A site with a worker of its own is only scanned by that one. All others are scanned by workers without sites.
- An address is at the site of the smallest range that has it. If none does, it's where an eye or a router has seen it.
- If a site's own worker is away, its devices wait for an hour. Then workers without sites scan them, if one has been there for all of that
  hour. After the central services themselves were away, they wait as well, so nobody at another site steps in for that. Another site's
  worker never does.

If a new worker's hostguard only lets it into networks at one of several sites, you needn't choose anything: it's for that site by itself, and
its page says so. That takes a range for each of these networks, or else nobody can tell where they are. For a worker that has scanned before, the page
offers it with one button.

Upgrade the central services first and then the workers. Until a worker has this version, its sites don't count, and the page says so.
Changing its sites needs no new enrollment: it knows within a minute. Scans that it has begun by then or is about to are ended, and done
by whoever has the site now.

A device with an address at each of two sites is scanned at the one that its page names, and only at the addresses there.

If the worker's host shouldn't let it anywhere else either, **Firewall guard** at the worker has the sections for hostguard to copy. That's a
choice: without them the worker scans all the same. If it should rather not, put `PANOPTES_WORKER_NEEDS_GUARD=true` into `.env` on its host. Then
it waits until hostguard's rules are in place, and the page says so.

**Scans by site** on the same page shows for each site how many devices were scanned in the last 24 hours, by which worker, and how many
are waiting.

## 10. Look for known vulnerabilities

Panoptes can compare the versions that the worker finds with public data about vulnerabilities: the
NVD, CISA's list of those that are being exploited, FIRST’s scores for how likely that is, and published support dates from endoflife.date. It
fetches nothing until you turn that on:

```sh
deploy/compose/setup.sh --vulnerabilities
docker compose -f deploy/compose/compose.yaml up -d --wait
```

Only the service `vulndata` connects to the internet for this, and only to `services.nvd.nist.gov`,
`www.cisa.gov`, `epss.empiricalsecurity.com` and `endoflife.date`, on port 443. It sends nothing about your network.

The first load takes a while, because the NVD limits how fast it can be asked, and it goes on where it
stopped if you interrupt it. With a [key from the NVD](https://nvd.nist.gov/developers/request-an-api-key)
it's faster: put that into `deploy/compose/secrets/nvd_key`, and start `vulndata` again.

A match only means that the version is one with that vulnerability. Nobody has tested it.

**A reverse proxy can answer for another machine.** When Panoptes can tell, it marks the vulnerability as possible. The count of likely
vulnerabilities can fall after an update even if nobody has repaired anything. A forwarded answer alone never triggers “New vulnerability”
or “Likely to be exploited”. You can still get a warning if attackers already use the vulnerability.
Searches with `self.*`, such as `self.serial:`, no longer find a proxy by what the machine behind it says.

nginx and Apache usually leave no sign of forwarding. HAProxy can also pass on a page without a trace, as can Traefik without TLS or
with a certificate of your own. In those cases the software behind the proxy can look like the proxy's own.

## Later

**Add your switches.** Then you can see which port a device is on: [Adding your first
switch](first-switch.md). If you have 50 or more, read [this](large-networks.md) first. If NetDisco reads them now, [Panoptes can take them over](netdisco.md).

**Get told.** Under **Monitor > Channels**, add a chat, a mailbox or a program of yours, and send a test
through it. That alone doesn't alert anybody yet: under **Monitor > Alerts**, choose what goes there. *New
device*, *Unknown DHCP server*, *IP address conflict* and *Eye offline* are a good start. Whatever is on a new
network from the beginning comes as one summary.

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
`upgrade.sh` already updates workers started with the central services. An eye's page says so if its version
is too old for the central services to hear it.

**Change the address or the names.** Run `setup.sh` with the new ones, and then `docker compose -f
deploy/compose/compose.yaml up -d --force-recreate`. After a new address, every eye and every worker has to
enroll again, because they know the old one. In the web UI, **Give it new keys** next to each shows the commands.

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
| `all predefined address pools have been fully subnetted` | Docker has no addresses left for new networks, because the host has so many. Remove those that nobody uses, or give Docker more with `default-address-pools` in `/etc/docker/daemon.json`. |
| NATS isn't healthy, and its log says `permission denied` | The source was fetched with a `umask` that keeps other users out, and the containers run as users of their own. `chmod -R a+rX deploy/compose/nats` lets them read their settings. |
| OpenSearch stops by itself | Check `vm.max_map_count` (step 2), and that there's enough memory. `OPENSEARCH_HEAP` in `.env` makes it use less. |
| `bind source path does not exist: /var/lib/panoptes-hostguard` | hostguard isn't on that host yet. Do step 7 first. |
| `upgrade.sh` stops with `No such image` | Run it again. It gets a version of itself that can go on from there. What was running still is. |
| The setup code doesn't work | It's a new one after every restart. Look at the log again, and take the last one. |
| The eye's container doesn't start, and names `/var/lib/panoptes-hostguard` | hostguard isn't installed on that host (step 7). |
| No devices appear in search | Check that search is [on](operations.md#turning-search-on-or-off). Under **Settings > Ranges**, check that the range belongs to this eye and uses the right interface. An eye that only listens has to wait for traffic. |
| The eye is online, but collects nothing | Its page in the web UI says why. `docker compose -f eye.yaml logs eye` on its host says more. |
| `interface ... isn't guarded` | hostguard doesn't know the interface of that range. Add it to `/etc/panoptes/hostguard.toml`, as a VLAN interface or as a management interface, and run `sudo ./install.sh` (step 7). |
| The host takes two minutes to start, or `systemd-networkd-wait-online` fails | The card below the VLANs waits for a router. Give it the two lines from the example in step 7. |
| Nothing shows what runs on it | The device's page says why it isn't scanned. The usual reason is that no worker is for its address space. |
| A device's page says that the worker connected to nothing | It says why next to it, such as the worker's own settings (`PANOPTES_WORKER_NEVER`). It's tried again after two minutes, and then less and less often. **Scan now** does it at once. |
| A device has a port that isn't among its services | Under **Services**, its page says so if something in between may be answering there, and why that can't be told from outside (step 9). |
| A range says that its anchor is in a network of containers | Docker took that network for itself on the eye's host. Set `default-address-pools` in `/etc/docker/daemon.json` to one that you don't use, restart Docker, and make that Docker network anew. The eye tries again every minute. |
| The worker finds nothing on a VLAN | hostguard doesn't let it there. The section `[worker]` of its configuration has to name the interface (step 9). |
| The eye finds nothing on a VLAN | Check that the interface has an address in that network, and that `ping` reaches a host there from the eye's host. |
