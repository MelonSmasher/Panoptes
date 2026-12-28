# VM test harness

Tests that change kernel network state (nftables, veth pairs, Docker networks,
IGMP/MLD) run in a throwaway [virtme-ng](https://github.com/arighi/virtme-ng)
VM, never on the host's own kernel. They live in `internal/vmtest` behind the
`vm` build tag.

## Files

| File | Role |
| --- | --- |
| `Dockerfile` | `panoptes-vm:build`: QEMU, virtme-ng, a Debian kernel with its modules, busybox, iproute2, nftables, iptables, Docker Engine and systemd |
| `run-test.sh` | Host side: boots the VM in a container, runs one test binary, maps the exit code |
| `guest.sh` | Guest side: runs as root inside the VM, mounted read-only by `run-test.sh` |
| `boots.sh` | Starts real systems with hostguard enabled, over and over; see [below](#start-real-systems) |
| `boots-guest.sh` | Its guest side |

## Build the image

```sh
docker build -t panoptes-vm:build deploy/vm
```

The base image is pinned by digest. The image has exactly one kernel
(`linux-image-amd64`); the build fails if that ever stops being true.

## Run a test

Compile a static test binary in the toolchain image, then hand it to the harness:

```sh
docker run --rm --user "$(id -u):$(id -g)" --cpus 2 --memory 4g \
  -v "$PWD":/src -e CGO_ENABLED=0 panoptes-dev:build \
  go test -c -tags vm -o /src/.ws/vmtest.test ./internal/vmtest
deploy/vm/run-test.sh .ws/vmtest.test [test args...]
```

`run-test.sh` boots the VM, runs the binary as root from the directory that
holds it with `-test.v=test2json -test.paniconexit0` plus your arguments, and
streams its stdout and stderr. Pipe stdout through
`go tool test2json -t -p <package>` for JSON events. A boot takes a few seconds.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0, 1, … | The test binary's own exit code (0 pass, 1 fail, 2 panic or bad flag) |
| 2 | Usage error; nothing was started |
| 3 | The VM or harness failed (boot failure, timeout, guest crash); there is no test result |

Environment:

| Variable | Effect |
| --- | --- |
| `PANOPTES_VM_IMAGE` | Image to boot (default `panoptes-vm:build`) |
| `PANOPTES_VM_TIMEOUT` | Wall-clock limit for the whole VM, `timeout(1)` syntax (default `20m`); exceeding it exits 3 |
| `PANOPTES_VM_VERBOSE=1` | Stream the guest kernel's console to stderr (stdout stays the test's) |
| `PANOPTES_*` | Every exported variable with this prefix is exported in the guest |

The guest also gets `PANOPTES_VM_HOST_KERNEL` (the host's `uname -r`). The VM
boots with `panoptes.vm=1` on its kernel command line; tests check for it before
they touch anything, because a container shares its host's `/proc/cmdline` and
can't fake it.

`PANOPTES_VM_SMOKE_FAIL=1` makes the smoke test fail on purpose. Use it to check
that a failing test still makes `run-test.sh` exit 1.

## How the VM boots

- The container runs as the host user (`--user $(id -u):$(id -g)`) with the
  group that owns `/dev/kvm` added (`--group-add`). It doesn't need root.
- `vng` boots the image's kernel under QEMU/KVM. The guest's root filesystem is
  the container's own, shared read-only over 9p (`--force-9p`). virtme-ng puts
  tmpfs overlays on `/etc`, `/usr`, `/var`, `/tmp` and so on, so the guest can
  write without changing the image.
- The test binary's directory is mounted read-only at `/panoptes/work`. A
  per-run temporary directory is shared read-write at `/panoptes/io`. That is
  how arguments and environment go in (as NUL-separated files, so nothing is
  re-parsed by a shell) and how the exit code comes out. The guest runs the test
  as root (`vng --user root`).
- The container has no network (`--network none`), drops all capabilities,
  sets `no-new-privileges` and has a read-only root with a tmpfs `/tmp`.
- `run-test.sh` names the container `panoptes-vm-<pid>-<random>` and records
  its ID with `--cidfile`. On exit or a signal it kills only that container.

## Docker and systemd in the guest

Neither runs by default. A test that needs one starts it:

- **Docker:** run `dockerd` with `--data-root` and `--exec-root` on `/run`, which is tmpfs.
  The writable directories are overlays already, and Docker can't stack its own on those.
  There's no network to pull an image, so import the one in the image:
  `docker import /usr/local/share/panoptes-vm/busybox.tar <name>`.
- **systemd:** virtme-ng has its own init, so start systemd in new PID, mount, IPC, UTS and
  cgroup namespaces with `container=other` in its environment. It shares the guest's network.

`internal/hostguard/docker_vm_test.go` and `cmd/panoptes-hostguard/install_vm_test.go` do this.

## Resource limits

Every container gets `--cpus 2 --memory 4g`. The VM inside it gets 2 vCPUs and
3G of RAM, which leaves headroom for QEMU itself. This host shares Docker with
other workloads, so keep these limits on anything you start here, and name
containers `panoptes-vm-*`.

## Why `--device /dev/kvm` and not `--privileged`

QEMU only needs to open `/dev/kvm`. Passing just that device, plus the group
that owns it, gives the container hardware virtualization and nothing else.
`--privileged` would hand the container every device, all capabilities, and no
seccomp or AppArmor confinement. That amounts to root on the host, for a job
that needs none of it. All the kernel-level work (nftables, veth, modules)
happens inside the guest kernel, which is disposable by design.

## Start real systems

The VMs above have no service manager of their own, so they can't show what hostguard's service does when
a system starts. `boots.sh` does, with Ubuntu Server 24.04 and 26.04 and Debian 13, each with cloud-init,
each firewall that hostguard has to get along with, and Docker:

```sh
docker buildx bake -f deploy/images/docker-bake.hcl eye-host
deploy/vm/boots.sh
```

After each start, somebody has to be able to log in, no service may be left out or fail that starts
without hostguard, and the rules have to be there before the network. With a broken configuration file,
hostguard must report the rejection and start on time with the last good configuration. If hostguard
crashes or hangs, the rest of the system must still start.

That takes more than an hour. What's always tested instead is
`TestNothingWaitsInACircle`, which works out the order from the units alone.
