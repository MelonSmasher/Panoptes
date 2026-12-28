#!/usr/bin/env bash
# Starts real systems with hostguard's service enabled, over and over, and checks that nothing else on
# them suffers: SSH, the network, Docker, other firewalls, and every service that systemd would leave
# out if two of them waited for each other. It also breaks hostguard, and checks the same again.
#
#   deploy/vm/boots.sh [--eye-host DIR] [--dir DIR] [--boots N] [--only SCENARIO] [SYSTEM...]
#
#   SYSTEM      ubuntu-24.04, ubuntu-26.04 or debian-13; all of them if none is named
#   --eye-host  what `docker buildx bake -f deploy/images/docker-bake.hcl eye-host` has made
#               (default dist/eye-host)
#   --dir       keeps the systems' images between runs, for two weeks (default /var/tmp/panoptes-boots).
#               The first run downloads them, and installs the firewalls and Docker. That takes the
#               internet and a few minutes for each. All the starts afterwards have no network at all.
#   --boots     how often each system starts with nothing but hostguard (default 10). Every other
#               scenario starts it 3 times.
#   --only      only these scenarios, separated by commas; `--only list` lists them
#   --run FILE --with DIR
#               something else than hostguard: runs FILE on each system as an ordinary user who may use sudo, as `FILE first`
#               and, after a restart, as `FILE again`. DIR is at /share/with there.
#
# Each system is a VM of 2 CPUs and 1.5 GB in a container of its own, one at a time, without any
# privileges but /dev/kvm. PANOPTES_VM_IMAGE, PANOPTES_VM_CPUSET and PANOPTES_VM_SHARES are as in
# run-test.sh. This has nothing to do with run-test.sh: the VMs there have no systemd of
# their own, so they can't show how a system starts.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
image=${PANOPTES_VM_IMAGE:-panoptes-vm:build}
eye_host=dist/eye-host dir=/var/tmp/panoptes-boots boots=10 only="" run="" with=""
systems=()
while (($#)); do
	case $1 in
	--eye-host) eye_host=$2 && shift 2 ;;
	--dir) dir=$2 && shift 2 ;;
	--boots) boots=$2 && shift 2 ;;
	--only) only=$2 && shift 2 ;;
	--run) run=$2 && shift 2 ;;
	--with) with=$2 && shift 2 ;;
	ubuntu-24.04 | ubuntu-26.04 | debian-13) systems+=("$1") && shift ;;
	*)
		sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}" >&2
		exit 2
		;;
	esac
done
((${#systems[@]})) || systems=(ubuntu-24.04 ubuntu-26.04 debian-13)

# Name, how many starts (0: as --boots says), whether hostguard is meant to work, and what to set up.
scenarios=(
	"hostguard|0|good|"
	"docker|3|good|docker"
	"nftables|3|good|nftables"
	"nftables-docker|3|good|nftables docker"
	"ufw|3|good|ufw"
	"ufw-docker|3|good|ufw docker"
	"firewalld|3|good|firewalld"
	"firewalld-docker|3|good|firewalld docker"
	"netfilter-persistent|3|good|netfilter-persistent"
	"netfilter-persistent-docker|3|good|netfilter-persistent docker"
	"crashes|3|bad|ufw docker crashes"
	"hangs|3|bad|ufw docker hangs"
	"bad-config|3|fallback|ufw docker bad-config"
)
if [[ $only == list ]]; then
	printf '%s\n' "${scenarios[@]%%|*}"
	exit 0
fi
command -v qemu-img >/dev/null || { echo "boots.sh: qemu-img is missing; it's in the package qemu-utils" >&2; exit 2; }
[[ -n $run || -x $eye_host/panoptes-hostguard ]] || { echo "boots.sh: there's no hostguard in $eye_host; see --help" >&2; exit 2; }
mkdir -p "$dir/share"
dir=$(cd "$dir" && pwd -P)
name=panoptes-vm-boots-$$
[[ -e $dir/key ]] || ssh-keygen -q -t ed25519 -N "" -C boots -f "$dir/key"
rm -rf "$dir/share/eye-host" "$dir/share/with"
[[ -n $run ]] || cp -R "$eye_host" "$dir/share/eye-host"
[[ -z $with ]] || cp -R "$with" "$dir/share/with"
[[ -z $run ]] || cp "$run" "$dir/share/run.sh"
cp "$here/boots-guest.sh" "$dir/share/"

vm() { # start NETWORK DISK
	docker run --detach --rm --init --name "$name" --cpus 2 --cpu-shares "${PANOPTES_VM_SHARES:-512}" \
		${PANOPTES_VM_CPUSET:+--cpuset-cpus "$PANOPTES_VM_CPUSET"} --memory 2g --memory-swap 2g \
		--device /dev/kvm --user "$(id -u):$(id -g)" --group-add "$(stat -c %g /dev/kvm)" --cap-drop ALL \
		--security-opt no-new-privileges --network "$1" --volume "$dir:$dir" "$image" \
		qemu-system-x86_64 -enable-kvm -cpu host -m 1536 -smp 2 -nographic -monitor none -serial "file:$dir/console.log" \
		-drive "file=$dir/$2,if=virtio,cache=unsafe" \
		-drive "if=virtio,format=raw,readonly=on,file.driver=vvfat,file.dir=$dir/seed,file.label=cidata,file.read-only=on" \
		-virtfs "local,path=$dir/share,mount_tag=share,security_model=none,readonly=on" \
		-netdev user,id=n0,ipv6=off,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=n0 >/dev/null
}
end() {
	docker stop --time 3 "$name" >/dev/null 2>&1 || true
	while docker inspect "$name" >/dev/null 2>&1; do sleep 0.2; done
}
trap end EXIT
guest() {
	# A connection to a system that's just going down would never end by itself.
	timeout 300 ssh -i "$dir/key" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 \
		-o ServerAliveInterval=3 -o ServerAliveCountMax=3 \
		-o "ProxyCommand=docker exec -i $name busybox nc 127.0.0.1 2222" tester@vm "$@" </dev/null
}
# started OLD: waits for a start other than OLD, and prints its ID. If nobody has got in after 3 minutes,
# nobody can.
started() {
	local id deadline=$((SECONDS + 180))
	while ((SECONDS < deadline)); do
		if id=$(guest cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [[ -n $id && $id != "$1" ]]; then
			echo "$id"
			return
		fi
		sleep 1
	done
	return 1
}

base() { # SYSTEM: the disk with everything installed, and nothing of it enabled
	local system=$1 url sums file
	[[ -z $(find "$dir" -maxdepth 1 -name "$system.img" -mtime -14) ]] || return 0
	case $system in
	ubuntu-24.04) url=https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img sums=SHA256SUMS ;;
	ubuntu-26.04) url=https://cloud-images.ubuntu.com/resolute/current/resolute-server-cloudimg-amd64.img sums=SHA256SUMS ;;
	debian-13) url=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-generic-amd64.qcow2 sums=SHA512SUMS ;;
	esac
	file=$(basename "$url")
	echo "== $system: getting its image ready"
	curl --fail --silent --show-error --location --output "$dir/$file" "$url"
	(cd "$dir" && curl --fail --silent --show-error --location "$(dirname "$url")/$sums" | grep -E "[ *]$file\$" |
		"$(tr '[:upper:]' '[:lower:]' <<<"${sums%SUMS}")sum" --check --quiet -)
	mv "$dir/$file" "$dir/$system.orig"
	qemu-img create -q -f qcow2 -F qcow2 -b "$dir/$system.orig" "$dir/$system.new" 20G
	vm bridge "$system.new"
	started "" >/dev/null || { echo "boots.sh: $system doesn't start" >&2; exit 1; }
	guest 'sudo cloud-init status --wait >/dev/null; sudo mkdir -p /share && sudo mount -t 9p -o trans=virtio,ro,version=9p2000.L share /share && sudo bash /share/boots-guest.sh install' ||
		{ echo "boots.sh: $system: installing failed" >&2; exit 1; }
	guest 'sudo systemctl poweroff' >/dev/null 2>&1 || true
	docker wait "$name" >/dev/null 2>&1 || true
	end
	mv "$dir/$system.new" "$dir/$system.img"
}

mkdir -p "$dir/seed"
printf 'instance-id: boots\nlocal-hostname: vm\n' >"$dir/seed/meta-data"
cat >"$dir/seed/user-data" <<EOT
#cloud-config
users:
  - name: tester
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    ssh_authorized_keys: ["$(<"$dir/key.pub")"]
EOT

failed=0 count=0
for system in "${systems[@]}"; do
	base "$system"
	if [[ -n $run ]]; then
		rm -f "$dir/run.img"
		qemu-img create -q -f qcow2 -F qcow2 -b "$dir/$system.img" "$dir/run.img"
		vm none run.img
		id="" bad=0
		for part in first again; do
			count=$((count + 1))
			if ! id=$(started "$id") || ! guest "sudo mkdir -p /share && sudo mount -t 9p -o trans=virtio,ro,version=9p2000.L share /share && bash /share/run.sh $part"; then
				echo "FAIL  $system, $(basename "$run") $part"
				bad=1 failed=1
				break
			fi
			guest 'sudo systemctl reboot' >/dev/null 2>&1 || true
		done
		((bad)) || echo "ok    $system, $(basename "$run")"
		end
		continue
	fi
	for scenario in "${scenarios[@]}"; do
		IFS='|' read -r what times expect setup <<<"$scenario"
		[[ -z $only || ,$only, == *",$what,"* ]] || continue
		((times)) || times=$boots
		rm -f "$dir/run.img"
		qemu-img create -q -f qcow2 -F qcow2 -b "$dir/$system.img" "$dir/run.img"
		vm none run.img
		if ! id=$(started ""); then
			echo "FAIL  $system, $what: it doesn't start, even without hostguard"
			failed=1
			end
			continue
		fi
		# How it starts with these services, but without hostguard. That's what it's compared to.
		if ! guest "sudo mkdir -p /share && sudo mount -t 9p -o trans=virtio,ro,version=9p2000.L share /share && sudo bash /share/boots-guest.sh setup $setup" >"$dir/setup.log" 2>&1; then
			echo "FAIL  $system, $what: setting it up failed:"
			tail -n 5 "$dir/setup.log"
			failed=1
			end
			continue
		fi
		guest 'sudo systemctl reboot' >/dev/null 2>&1 || true
		if ! id=$(started "$id") || ! guest 'sudo bash /opt/boots/guest.sh before'; then
			echo "FAIL  $system, $what: it doesn't start with these services, even without hostguard"
			failed=1
			end
			continue
		fi
		guest "sudo bash /opt/boots/guest.sh hostguard $setup" >"$dir/setup.log" 2>&1 || {
			echo "FAIL  $system, $what: installing hostguard failed:"
			tail -n 5 "$dir/setup.log"
			failed=1
			end
			continue
		}
		bad=0
		for ((n = 1; n <= times; n++)); do
			count=$((count + 1))
			guest 'sudo systemctl reboot' >/dev/null 2>&1 || true
			if ! id=$(started "$id"); then
				echo "FAIL  $system, $what, start $n: nobody can log in. The console's last words:"
				grep -aE 'ordering cycle|FAILED|Failed to start' "$dir/console.log" | tail -n 8 || true
				bad=1
				break
			fi
			if ! guest "sudo bash /opt/boots/guest.sh check $expect" >"$dir/check.log" 2>&1; then
				echo "FAIL  $system, $what, start $n:"
				sed 's/^/        /' "$dir/check.log"
				bad=1
			fi
		done
		if ((!bad)); then
			echo "ok    $system, $what: $times starts; the last one: $(tail -n 1 "$dir/check.log")"
			# Then the others load their rules again, while everything runs.
			if [[ $expect == good && -n $setup ]]; then
				guest "sudo bash /opt/boots/guest.sh flush $setup" >"$dir/check.log" 2>&1 || bad=1
				sed 's/^/        /' "$dir/check.log"
			fi
		fi
		((!bad)) || failed=1
		end
	done
done
rm -f "$dir/run.img"
echo "$count starts"
((!failed)) || { echo "boots.sh: not everything was as it should be" >&2; exit 1; }
