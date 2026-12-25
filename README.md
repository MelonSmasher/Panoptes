# Panoptes

Search the devices on your own network the way Shodan searches the internet. You host it yourself: there's no account and no
cloud service behind it.

![The start page: every address range as a strip with a bar for each device, what needs a look, and saved searches](docs/pictures/home.png)

```
port:3389 site:Warehouse
ssl.cert.expires:<30d
vuln:CVE-2024-6387
tag:camera status:stale
```

## What it does

- **Finds devices** by sweeping your address ranges, by listening to DHCP, mDNS, SSDP, NetBIOS, LLDP and CDP, and by
  reading switches and routers over SNMP. A device stays the same one when its address changes.
- **Knows where they are:** which switch, port and VLAN, or which access point. It keeps the history too.
- **Looks at what runs on them:** open ports, banners, certificates, and screenshots of web pages if you turn that on. From
  all of it, Panoptes works out the maker, the model and the operating system.
- **Checks software for known vulnerabilities.** The ones that attackers already use come first.
- **Draws your switches** port by port, with the cables between them, and shows who loses the network if you pull one.
- **Tells you** by email, Slack, Teams, Matrix or webhook when something is new, gone or wrong.

![The map: the front of a switch with its ports, and lines to access points, a router and another switch](docs/pictures/map.png)

It reads and never configures anything: no SNMP SET, no login on a switch, no guessing of passwords. You can exclude
devices that must be left alone, and printers, controllers and medical devices are treated with care from the start.

## Try it

You need an x86-64 Linux host with Docker, 6 GB of free memory and 20 GB of disk.

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes && cd panoptes
deploy/compose/setup.sh --address 192.0.2.10    # this host's own address
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443` and enter the code. Then add an eye, which is what finds devices:
[Installing Panoptes](docs/install.md) goes through all of it.

## How it's built

| Part | What it does | Where it runs |
|---|---|---|
| **Eyes** | sweep, listen, and read switches | in each network, as many as you like |
| **Workers** | connect to open ports and look at what's there | anywhere that reaches the devices |
| **Central services** | merge what comes in, and serve the web UI and the API | one host. They never touch your devices |

Go, PostgreSQL, OpenSearch and NATS JetStream, with a web UI in React and TypeScript.

## Status

Early development. There are no releases yet, and things still change. `deploy/compose/backup.sh` makes a backup. Use it.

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
