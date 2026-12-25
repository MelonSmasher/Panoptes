# panoptes-vm: boots a throwaway virtme-ng VM so tests that need a real kernel
# (nftables, veth, Docker networks, IGMP/MLD) never touch the host's.
# Build: docker build -t panoptes-vm:build deploy/vm
# The guest's root filesystem is this image, shared read-only over 9p, so every
# tool a test shells out to (ip, nft, ...) has to be installed here.

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

ARG DEBIAN_FRONTEND=noninteractive

# Docker Engine, for the tests with Docker networks: the oldest major version that Compose
# needs is 28, so this is a current one. The static build has no packages to pull in.
ADD --checksum=sha256:6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9 \
    https://download.docker.com/linux/static/stable/x86_64/docker-29.10.2.tgz /tmp/docker.tgz

RUN <<SH
set -eu
apt-get update
# virtme-ng: boots a kernel with the image's root fs shared into the guest.
# qemu-system-x86: the VM itself (KVM via --device /dev/kvm, never --privileged).
# linux-image-amd64: the guest kernel, with its modules in /lib/modules.
# busybox-static: virtme-ng builds its tiny initramfs from it.
# iproute2, nftables, kmod: what the firewall tests drive inside the guest.
# iptables: how Docker writes its rules.
# systemd: the installer's tests start it inside the guest, to run the service.
apt-get install -y --no-install-recommends \
    virtme-ng \
    qemu-system-x86 \
    linux-image-amd64 \
    busybox-static \
    kmod \
    iproute2 \
    nftables \
    iptables \
    systemd \
    coreutils \
    procps
# The container runs as the host user, so the kernel image must be world-readable.
chmod 0644 /boot/vmlinuz-*
# virtme-ng builds its own initramfs; the distro one is dead weight.
rm -f /boot/initrd.img-*
# Exactly one kernel: the harness looks it up by listing /lib/modules.
test "$(ls /lib/modules | wc -l)" -eq 1
rm -rf /var/lib/apt/lists/*
tar --extract --file /tmp/docker.tgz --directory /usr/local/bin --strip-components 1 --no-same-owner
rm /tmp/docker.tgz
# An image for the containers in the tests, because the guest has no network to pull one:
# docker import /usr/local/share/panoptes-vm/busybox.tar
mkdir -p /tmp/busybox/bin /usr/local/share/panoptes-vm
cp /bin/busybox /tmp/busybox/bin/
tar --create --file /usr/local/share/panoptes-vm/busybox.tar --directory /tmp/busybox bin
rm -r /tmp/busybox
SH

LABEL org.opencontainers.image.title="panoptes-vm"
