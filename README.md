# Panoptes

Panoptes keeps a searchable inventory of your network. You run it on your own server and create the first
administrator account there. Try searches like these to find remote desktops or certificates about to expire.

[See what it looks like](https://melonsmasher.github.io/Panoptes/), or [try the demo](https://melonsmasher.github.io/Panoptes/demo/) with made-up devices.

![The start page: every address range as a strip with a bar for each device, what needs a look, and saved searches](docs/pictures/home.png)

```
port:3389 site:Warehouse
ssl.cert.expires:<30d
vuln:CVE-2024-6387
tag:camera status:stale
```

To find a device, start with its name, address or an open port. If you give Panoptes a read-only SNMP
login for your switches, you can follow the device back to a port or access point and see where it was before.
You can also ask for an alert when a new device appears.

![The map: the front of a switch with its ports, and lines to access points, a router and another switch](docs/pictures/map.png)

Before you add a range, exclude devices that need to be left alone. An eye can send pings and try TCP
ports through a router even without a worker. [What an eye sends](docs/install.md#8-add-the-eye) explains
how to limit it. Workers look at services in more detail. Screenshots are optional.

## Try it

You need an x86-64 Linux host with Docker Engine 28+, Compose 2.24+, Git and OpenSSL. Allow 6 GB of free memory
and 20 GB of disk for 500 devices. Replace `192.0.2.10` with the host's management address.

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes && cd panoptes
deploy/compose/setup.sh --address 192.0.2.10    # this host's own address
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443` at your address and enter the last code in the log. Follow the
[installation guide from step 5](docs/install.md#5-sign-in) to back up the keys and add your first eye.

## How it's built

| Part | What it does | Where it runs |
|---|---|---|
| **Eyes** | sweep, listen, and read switches | in each network, as many as you like |
| **Workers** | connect to open ports and look at what's there | anywhere that reaches the devices |
| **Central services** | merge what comes in, and serve the web UI and the API | one host. They do no device scans |

Go, PostgreSQL, OpenSearch and NATS JetStream, with a web UI in React and TypeScript.

## Status

Panoptes is in early development. [Back up the installation](docs/operations.md#backups) before you [upgrade](docs/operations.md#upgrading).

## Documentation

- [Installing it](docs/install.md)
- [Adding your first switch](docs/first-switch.md), and [doing it carefully with many](docs/large-networks.md)
- [Keeping it running](docs/operations.md): backups, upgrades, disk space
- [Signing in with Entra ID, Google or Keycloak](docs/single-sign-on.md)
- [Asking it from a script](docs/scripts.md)
- [Who signed in with which device](docs/network-signins.md), from Windows servers with NPS
- [Coming from NetDisco](docs/netdisco.md)

## Working on it

```sh
go test ./...                                        # what needs no database
cd web && pnpm install && VITE_SAMPLE=true pnpm dev  # the web UI with made-up devices, without a server
```

[docs/decisions](docs/decisions/README.md) says why things are the way they are, and [web/README.md](web/README.md) how a
page is made.
