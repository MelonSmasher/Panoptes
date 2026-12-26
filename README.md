# Panoptes

**Search your own network.** Panoptes finds the devices on it, what runs on them, and where they're plugged in. You host it yourself.

[See what it does](https://melonsmasher.github.io/Panoptes/), [try the demo](https://melonsmasher.github.io/Panoptes/demo/) with made-up devices, or [install it](#run-it-yourself).

![The start page: every address range as a strip with a bar for each device, what needs a look, and saved searches](docs/pictures/home.png)

Search by port, maker, model, system, certificate, VLAN or known vulnerability:

```
port:3389 site:Warehouse
ssl.cert.expires:<30d
vuln:CVE-2024-6387
tag:camera status:stale
```

With a read-only SNMP login for your switches, the map shows where each device is plugged in, and what you'd cut off by pulling a cable.

![The map: the front of a switch with its ports, and lines to access points, a router and another switch](docs/pictures/map.png)

Panoptes can tell you by email, Slack, Teams, Matrix or webhook when something happens, such as a new device.

## It changes nothing on your network

It reads switches over SNMP, never sets anything, and never guesses a password.

| Part | What it does | Where it runs |
|---|---|---|
| **Eyes** | listen, sweep your address ranges and read switches | in each network. One can cover several VLANs. |
| **Workers** | connect to open ports and look at what answers | anywhere that reaches the devices |
| **Central services** | put it all together and serve the web UI. They don't scan anything. | one host |

**Before you add a range, exclude devices that need to be left alone.** An eye sends pings and can try TCP ports, even without a worker:
[what an eye sends](docs/install.md#8-add-the-eye).

## Run it yourself

You need an x86-64 Linux host with Docker Engine 28+, Compose 2.24+, Git and OpenSSL, and a user who may use Docker. It takes 6 GB of free memory, and 20 GB of disk for
500 devices. Replace `192.0.2.10` with the host's own address.

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes && cd panoptes
deploy/compose/setup.sh --address 192.0.2.10    # this host's own address
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443` and enter the last code in the log. Then follow the [installation guide from step 5](docs/install.md#5-sign-in) to
back up the keys and add an eye, which is what finds devices.

Panoptes is in early development and has no releases yet. [Back it up](docs/operations.md#backups) before you
[upgrade](docs/operations.md#upgrading).

## Guides

- [Installing Panoptes](docs/install.md)
- [Adding your first switch](docs/first-switch.md)
- [Large networks](docs/large-networks.md)
- [Backups, upgrades and disk space](docs/operations.md)
- [Signing in with Entra ID, Google or Keycloak](docs/single-sign-on.md)
- [Who signed in with which device](docs/network-signins.md)
- [Whose a device is](docs/whose-devices.md)
- [Names from Windows DHCP servers](docs/dhcp-leases.md)
- [Asking it from a script](docs/scripts.md)
- [Coming from NetDisco](docs/netdisco.md)

## Working on it

Go, PostgreSQL, OpenSearch and NATS JetStream, with a web UI in React and TypeScript.

```sh
go test ./...                                        # what needs no database
cd web && pnpm install && VITE_SAMPLE=true pnpm dev  # the web UI with made-up devices, without a server
```

[docs/decisions](docs/decisions/README.md) says why things are the way they are, and [web/README.md](web/README.md) how a page is made.
[docs/third-party.md](docs/third-party.md) lists what comes from others.
