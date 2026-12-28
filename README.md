# Panoptes

Panoptes finds every device on your network, what runs on it and where it's plugged in.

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

| Part | What it does | Where it runs |
|---|---|---|
| **Eyes** | listen, sweep your address ranges and read switches | in each network |
| **Workers** | connect to open ports and look at what answers | anywhere that reaches the devices |
| **Central services** | put it all together and serve the web UI | one host |

## Run it yourself

```sh
git clone https://github.com/MelonSmasher/Panoptes.git panoptes && cd panoptes
deploy/compose/setup.sh --address 192.0.2.10    # this host's own address
docker compose -f deploy/compose/compose.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml logs panoptes | grep -o '"setup_code":"[^"]*"'
```

Open `https://192.0.2.10:8443` and enter the code. The [installation guide](docs/install.md) goes on from there.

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

## License

Panoptes is licensed under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`).
[Third-party components](docs/third-party.md) keep their own licenses.

For the source of an official build, open **Source code (AGPLv3)** in the account menu.
The container labels `org.opencontainers.image.source` and `org.opencontainers.image.revision` also identify the repository and commit.
