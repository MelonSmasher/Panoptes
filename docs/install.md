# Installing Panoptes

Steps 1 to 5 set up the central services on one host. Steps 6 to 8 add an eye, on the same host or another. Replace `192.0.2.10` with the
central host's own address.

## What you need

| | Central host | Host of an eye or a worker |
|---|---|---|
| System | x86-64 Linux | x86-64 Linux with systemd |
| Free memory | 6 GB | 512 MB for an eye, 1 GB for a worker |
| Free disk | 20 GB for 500 devices, 100 GB for 5,000 | 2 GB |
| Software | Docker Engine 28, Docker Compose 2.24, Git, OpenSSL | Docker Engine 28, Docker Compose 2.24, nftables |
| Open ports | 8443 for browsers, 8444 and 4222 for eyes and workers | |

On Ubuntu Server 24.04, this installs all of it. For other systems, see [Docker's instructions](https://docs.docker.com/engine/install/).

```sh
sudo apt update && sudo apt install docker.io docker-compose-v2 git openssl nftables
```

This lets your user run Docker from the next login on, which is as good as being root on that host:

```sh
sudo usermod -aG docker "$USER"
```

## 1. Get the source

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes
cd panoptes
```

## 2. Make the settings and secrets

Add `--name panoptes.example` for each DNS name of this host.

```sh
deploy/compose/setup.sh --address 192.0.2.10
```

If it says that OpenSearch needs a higher `vm.max_map_count`, run this:

```sh
echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-panoptes.conf
sudo sysctl --system
```

## 3. Build the images, if you want to

Step 4 downloads them. This builds them from the source instead, with the plugin `docker buildx`:

```sh
PANOPTES_RELEASE=$(git describe --tags --always) docker buildx bake -f deploy/images/docker-bake.hcl
```

## 4. Start it

```sh
docker compose -f deploy/compose/compose.yaml up -d --wait
```

## 5. Sign in

This shows the setup code:

```sh
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443` and accept the certificate, or import `deploy/compose/secrets/ca/ca.crt` into the browser first. Enter the code,
and make the first user.

Then back up the keys that every eye depends on:

```sh
deploy/compose/backup.sh
```

Write down the key that it shows, because nobody can open the backup without it. Copy the file from `deploy/compose/backups/` to another
machine, and [make one every night](operations.md#backups).

## 6. Get what an eye's host needs

Run this on the eye's host. Steps 7 and 8 go on in the directory `eye-host`.

```sh
docker create --pull always --name eye-host ghcr.io/melonsmasher/panoptes-eye-host:dev -
docker cp eye-host:/eye-host .
docker rm eye-host
cd eye-host
```

If you've built the images yourself, copy them there first, and leave out `--pull always`:

```sh
docker save ghcr.io/melonsmasher/panoptes-eye-host:dev ghcr.io/melonsmasher/panoptes-eye:dev | ssh eye.example docker load
```

## 7. Prepare the eye's host

Give the host an interface in each VLAN that the eye should look at. With netplan, that's a file such as `/etc/netplan/70-panoptes.yaml`:

```yaml
network:
  version: 2
  ethernets:
    eno2: # the card that the VLANs arrive on
      accept-ra: false
      link-local: []
  vlans:
    vlan10:
      id: 10
      link: eno2
      addresses: [192.0.2.250/24] # a free address in that VLAN
      accept-ra: false
```

```sh
sudo netplan apply
```

Then install hostguard, the firewall that keeps the VLANs apart on this host:

| The eye looks at | Run |
|---|---|
| VLANs | `sudo ./install.sh --vlan vlan10 --vlan vlan20` |
| only the network that you manage the host through | `sudo ./install.sh --no-vlans` |
| more cards without VLANs | `sudo ./install.sh --no-vlans --management eno1 --management eno3` |

It stops if that would lock you out.

## 8. Add the eye

In the web UI, add a site and then an eye under **Settings**. It shows the commands to run in `eye-host`.

Add devices that must be left alone under **Settings > Exclusions** first, because the eye starts as soon as it has a range. Then add a network
under **Settings > Ranges**, such as `192.0.2.0/24`. The first devices are there after a minute or two.

## 9. Add a worker

A worker connects to the devices' ports, and finds out what runs on them.

**First, exclude old printers, industrial controllers and medical devices,** because a connection can stop them.

On a host with VLAN interfaces, enter what the worker may reach into a copy of `hostguard.example.toml`, and install it:

```sh
sudo ./install.sh --config hostguard.toml
```

Then add the worker under **Settings > Workers**, which shows the commands to run in `eye-host`. To run it on the central host, enroll it in the
directory `panoptes` instead, add `worker` to `COMPOSE_PROFILES` in `deploy/compose/.env`, and start it:

```sh
docker compose -f deploy/compose/compose.yaml run --rm worker enroll --server https://192.0.2.10:8444 --token panoptes1_...
docker compose -f deploy/compose/compose.yaml up -d --wait
```

If an address space spans several sites, add a worker at each, and choose its sites under **Settings > Workers**.

### Pictures of web pages

Add `screenshots` to `COMPOSE_PROFILES`, or start the worker with `--profile worker --profile screenshots`.

If the log of the service `browser` says that Chromium can't start its sandbox, load its AppArmor profile, and start the worker again. For a
worker on another host, that file and `.env` are in `eye-host`.

```sh
sudo install -m 0644 deploy/images/chromium/apparmor-panoptes-browser /etc/apparmor.d/panoptes-browser
sudo apparmor_parser -r /etc/apparmor.d/panoptes-browser
echo PANOPTES_BROWSER_APPARMOR=panoptes-browser >>deploy/compose/.env
```

### Pictures of screens and cameras

Set `PANOPTES_VNC_PICTURES=1` for VNC screens and `PANOPTES_CAMERA_PICTURES=1` for cameras in `deploy/compose/.env`, and repeat step 4. Then
allow them on a device's page, under **Services**, or for all cameras under **Settings > Workers**.

Cameras that send H.264 or H.265 need a decoder, which you build in the directory `panoptes`, and again after each upgrade:

```sh
docker build --pull --no-cache -f deploy/images/decoder/Dockerfile -t panoptes-decoder .
```

Add `decoder` to `COMPOSE_PROFILES`, or start the worker with `--profile decoder` too. For a worker on another host, copy the image there first:

```sh
docker save panoptes-decoder | ssh worker.example docker load
```

## 10. Look for known vulnerabilities

This downloads data about them from `services.nvd.nist.gov`, `www.cisa.gov`, `epss.empiricalsecurity.com` and `endoflife.date`:

```sh
deploy/compose/setup.sh --vulnerabilities
docker compose -f deploy/compose/compose.yaml up -d --wait
```

## Later

- Add [your first switch](first-switch.md), [many of them](large-networks.md), or [those that NetDisco reads](netdisco.md).
- Get alerts: add where they go under **Monitor > Channels**, and choose them under **Monitor > Alerts**.
- Look after [backups, upgrades and disk space](operations.md).

### Upgrade

This makes a backup, and starts the newest version:

```sh
deploy/compose/upgrade.sh
```

Then upgrade the eyes, and the workers last. On each host, repeat step 6 in the same directory as before, and run this in `eye-host`:

```sh
sudo ./install.sh                               # an eye's host, or a worker's with VLAN interfaces
docker compose -f eye.yaml --profile eye pull   # leave this out if you build the images yourself
docker compose -f eye.yaml --profile eye up -d
```

For a worker, use `enrichment.yaml` and `--profile worker`.

### Change the address or the names

Run `setup.sh` with the new ones, and then:

```sh
docker compose -f deploy/compose/compose.yaml up -d --force-recreate
```

After a new address, press **Give it new keys** next to each eye and worker, and run the commands that it shows.

### Remove it

```sh
docker compose -f eye.yaml --profile '*' down --volumes                     # on an eye's host
docker compose -f enrichment.yaml --profile '*' down --volumes              # on a worker's host
docker compose -f deploy/compose/compose.yaml --profile '*' down --volumes  # on the central host: deletes everything that Panoptes knows
sudo ./install.sh uninstall --purge                                         # on an eye's host
```

The passwords and keys stay in `deploy/compose/.env` and `deploy/compose/secrets/` until you delete them.

## If something doesn't work

| What you see | What to do |
|---|---|
| Anything that you can't explain | Run `docker compose -f deploy/compose/compose.yaml exec panoptes /app doctor`. |
| A service isn't healthy | Read `docker compose -f deploy/compose/compose.yaml logs <service>`. |
| `port is already allocated` | Set `PANOPTES_UI_PORT`, `PANOPTES_ENROLL_PORT` or `PANOPTES_NATS_PORT` in `deploy/compose/.env`. |
| `cannot assign requested address` | Run `setup.sh` again with an address of this host. |
| `all predefined address pools have been fully subnetted` | Add `default-address-pools` to `/etc/docker/daemon.json`, and restart Docker. |
| `permission denied` in the log of NATS | Run `chmod -R a+rX deploy/compose/nats`. |
| OpenSearch stops by itself | Set `vm.max_map_count` as in step 2, or a smaller `OPENSEARCH_HEAP` in `deploy/compose/.env`. |
| `upgrade.sh` stops with `No such image` | Run it again. |
| The setup code doesn't work | Take the last one in the log. |
| `bind source path does not exist: /var/lib/panoptes-hostguard` | Do step 7 first. |
| `interface ... isn't guarded` | Add it to `vlan_interfaces` or `management_interfaces` in `/etc/panoptes/hostguard.toml`, and run `sudo ./install.sh`. |
| `systemd-networkd-wait-online` fails | Give the card below the VLANs `accept-ra: false` and `link-local: []`, as in step 7. |
| The eye finds nothing on a VLAN | Give the interface an address in that network. |
| The worker finds nothing on a VLAN | Add the interface to `[worker]` in `/etc/panoptes/hostguard.toml`, and run `sudo ./install.sh`. |
| A range's anchor is in a network of containers | Set `default-address-pools` in `/etc/docker/daemon.json` to a network that you don't use, restart Docker, and make that Docker network anew. |
| A device with several addresses doesn't answer over SNMP | Have Panoptes ask it at the address that it answers from. |
