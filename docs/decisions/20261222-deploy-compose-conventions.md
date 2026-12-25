# How the Compose installation fits together

**Context.** Several areas add services, secrets and mounts to `deploy/compose`, and the
programs they run have to agree with it on paths, users and networks.

**Decision.**

- One file per area, listed in `compose.yaml`. `compose_test.go` holds every service to the
  same rules: no capabilities, not root, read-only root, ports only on
  `${PANOPTES_MGMT_ADDR}`, images pinned by digest.
- Our images have the program at `/app` and run as 65532. `/var/lib/panoptes` is theirs to
  write to, once a volume is mounted there. One Dockerfile builds any program under `cmd/`.
- `setup.sh` writes `secrets/`. The directory is closed to other users of the host. The files
  in it are readable, because containers run as users the host doesn't know. A secret that's
  replaced while a service runs needs its directory mounted, not the file: a mounted file
  stays the old one after a rename.
- The keys of the message bus are in the volume `nats-auth`, not in `secrets/`, because the
  role `nats-auth` makes and renews them. Every reader mounts only its own directory of it:
  NATS `server/`, the central services `services/`, the api `api/`, and enrollment `issuer/`. The role
  runs in a container of its own, and so does `enrollment`, which signs the JWTs of eyes. The service
  `panoptes` runs every other role.
- A role that leaves `panoptes` for a container of its own needs an entry in
  `PANOPTES_NATS_PROCESSES`, and gets credentials in `services/`.
- Postgres is on the network `data` and OpenSearch on `search`. Both have isolated gateways, so
  even the host can't reach them. This needs Docker Engine 28. The eye shares the host's network.
- OpenSearch has no login, and has the whole inventory. So only `panoptes` is on its network, and
  above all not `enrollment`, which strangers can talk to.
- Each process with privileges of its own in the database has a login of its own, whose URL is a
  file in `secrets/`. `migrate` gets all of them and sets them up.
- The eye gets `NET_RAW` from a file capability on its binary. Adding it to the container
  isn't enough for a process that isn't root.
- hostguard's status directory is `/var/lib/panoptes-hostguard`, on the host and in the eye.
  It has to exist before Docker starts, and stay the same directory when hostguard restarts.
  Otherwise the eye doesn't start, or keeps looking at the old one. So it can't be a systemd
  `RuntimeDirectory`.

**What it rules out.**

- Other containers on the networks `data` and `search`, and Docker older than 28.
- Reaching Postgres or OpenSearch from the host with anything but `docker compose exec`.
