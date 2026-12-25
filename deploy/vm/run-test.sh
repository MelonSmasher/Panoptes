#!/usr/bin/env bash
# Boot a throwaway virtme-ng VM and run one statically linked Go test binary in
# it, as root, from the directory that contains the binary.
#
#   deploy/vm/run-test.sh <path-to-test-binary> [test args...]
#
# The binary runs with -test.v=test2json -test.paniconexit0 (what `go test -json`
# passes), so stdout can be piped into `go tool test2json`. Exit codes:
#   0, 1, ...  the test binary's own exit code (0 pass, 1 fail, 2 panic/flags)
#   2          usage error, before anything started
#   3          the VM or the harness failed: no test result exists
#
# Environment:
#   PANOPTES_VM_IMAGE    image to boot from (default panoptes-vm:build)
#   PANOPTES_VM_TIMEOUT  wall-clock limit for the whole VM, `timeout` syntax
#                        (default 20m); hitting it exits 3
#   PANOPTES_VM_CPUSET   the host's CPUs it may use (default: any two)
#   PANOPTES_VM_SHARES   its weight for CPU time when the host is busy (Docker's default is
#                        1024)
#   PANOPTES_VM_VERBOSE  1 = stream the guest kernel's console to stderr
#   PANOPTES_*           every variable with this prefix is exported in the
#                        guest, e.g. PANOPTES_VM_SMOKE_FAIL=1
# It waits while the machine is short of memory or disk space (tools/lib/room.sh).
# The guest also gets PANOPTES_VM_HOST_KERNEL, the host's `uname -r`.
set -euo pipefail

readonly EXIT_USAGE=2 EXIT_VM=3
readonly image=${PANOPTES_VM_IMAGE:-panoptes-vm:build}
readonly timeout=${PANOPTES_VM_TIMEOUT:-20m}
docker_extra=()
if [[ -n ${PANOPTES_VM_CPUSET:-} ]]; then
    docker_extra+=(--cpuset-cpus "$PANOPTES_VM_CPUSET")
fi
if [[ -n ${PANOPTES_VM_SHARES:-} ]]; then
    docker_extra+=(--cpu-shares "$PANOPTES_VM_SHARES")
fi
vng_extra=()
if [[ ${PANOPTES_VM_VERBOSE:-} == 1 ]]; then
    vng_extra+=(--verbose)
fi

msg() { printf 'run-test.sh: %s\n' "$*" >&2; }
vm_fail() {
    msg "VM FAILURE (no test result): $*"
    exit "$EXIT_VM"
}

if [[ $# -lt 1 || $1 == -h || $1 == --help ]]; then
    sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}" >&2
    exit "$EXIT_USAGE"
fi
if [[ ! -f $1 || ! -x $1 ]]; then
    msg "not an executable file: $1"
    exit "$EXIT_USAGE"
fi
bin_dir=$(cd "$(dirname "$1")" && pwd -P)
bin_name=$(basename "$1")
shift
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

[[ -c /dev/kvm ]] || vm_fail "/dev/kvm is missing; this harness needs hardware virtualization"
docker image inspect "$image" >/dev/null 2>&1 ||
    vm_fail "image $image not found; build it with: docker build -t panoptes-vm:build deploy/vm"

# Panoptes' tools say when the machine has room for it. The installed copy is in share/vm.
for room in "$here/../../tools/lib/room.sh" "$here/../../lib/room.sh"; do
    if [[ -f $room ]]; then
        # shellcheck source=../../tools/lib/room.sh
        . "$room"
        await_room "a VM for $bin_name"
        break
    fi
done

# work/io is shared read-write with the guest; work/cid stays on the host.
work=$(mktemp -d "${TMPDIR:-/tmp}/panoptes-vm.XXXXXX")
mkdir "$work/io"
docker_pid=
# shellcheck disable=SC2329 # invoked by the EXIT trap below.
cleanup() {
    # Only ever touch the container this run created, identified by the ID
    # docker wrote to the cidfile. If we were interrupted while docker was
    # still creating it, give the cidfile a few seconds to appear.
    if [[ -n $docker_pid ]] && kill -0 "$docker_pid" 2>/dev/null; then
        for _ in {1..50}; do
            if [[ -s $work/cid ]] || ! kill -0 "$docker_pid" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
    fi
    if [[ -s $work/cid ]]; then
        docker kill "$(<"$work/cid")" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Arguments and environment cross into the guest as NUL-separated files, so no
# value is ever re-parsed by a shell.
printf '%s' "$bin_name" >"$work/io/binary"
: >"$work/io/args"
if [[ $# -gt 0 ]]; then
    printf '%s\0' "$@" >"$work/io/args"
fi
{
    while IFS= read -r name; do
        if [[ $name == PANOPTES_* ]]; then
            printf '%s=%s\0' "$name" "${!name}"
        fi
    done < <(compgen -e)
    printf 'PANOPTES_VM_HOST_KERNEL=%s\0' "$(uname -r)"
} >"$work/io/env"

# --device /dev/kvm plus the kvm group is all QEMU needs: no --privileged, no
# capabilities, no root. The guest's root filesystem is this container's,
# shared read-only over 9p; /panoptes/io is the only writable share.
# Guest: 2 vCPUs and 3G inside a container capped at 2 CPUs and 4g.
# The kernel is the image's only one (the Dockerfile asserts that).
# docker runs in the background so a signal to this script is handled at once
# (bash defers traps until a foreground command returns).
docker run --rm --init \
    --name "panoptes-vm-$$-$RANDOM" \
    --cidfile "$work/cid" \
    --cpus 2 --memory 4g --oom-score-adj 600 "${docker_extra[@]}" \
    --device /dev/kvm \
    --user "$(id -u):$(id -g)" \
    --group-add "$(stat -c %g /dev/kvm)" \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --network none \
    --read-only --tmpfs /tmp \
    -e HOME=/tmp \
    -v "$bin_dir:/panoptes/work:ro" \
    -v "$here/guest.sh:/panoptes/guest.sh:ro" \
    -v "$work/io:/panoptes/io" \
    "$image" \
    bash -c 'exec timeout --kill-after=30s "$0" vng --run "$(ls /lib/modules)" "$@"' "$timeout" \
    --user root \
    --cpus 2 --memory 3G \
    --force-9p \
    --rwdir /panoptes/io \
    --cwd /panoptes/work \
    --append panoptes.vm=1 \
    "${vng_extra[@]}" \
    --exec 'bash /panoptes/guest.sh' &
docker_pid=$!
rc=0
wait "$docker_pid" || rc=$?
docker_pid=

if [[ ! -e $work/io/booted ]]; then
    vm_fail "the VM never got as far as starting the test (docker/vng exit $rc); see the output above, and rerun with PANOPTES_VM_VERBOSE=1 for the guest kernel's console"
fi
if [[ ! -s $work/io/exit ]]; then
    if [[ $rc -eq 124 || $rc -eq 137 ]]; then
        vm_fail "timed out after $timeout before the test finished"
    fi
    vm_fail "the VM booted but stopped before the test reported an exit code (docker/vng exit $rc); rerun with PANOPTES_VM_VERBOSE=1 for the guest kernel's console"
fi
test_rc=$(<"$work/io/exit")
if [[ $test_rc != "$rc" ]]; then
    msg "warning: test exited $test_rc but the VM exited $rc; reporting the test's code"
fi
exit "$test_rc"
