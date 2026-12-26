#!/usr/bin/env bash
# Installs the Panoptes host firewall guard on an eye host, upgrades it, or removes it.
#
#   sudo ./install.sh --vlan vlan10 --vlan vlan20     install, or add these to the configuration
#   sudo ./install.sh --config hostguard.toml         install, or change the configuration
#   sudo ./install.sh                                 upgrade, or repair
#   sudo ./install.sh uninstall [--purge]             remove; --purge takes the settings too
#
# Options for installing:
#   --vlan <interface>        an interface on a collected VLAN; repeat it for each one
#   --no-vlans                this host only collects its management subnet
#   --management <interface>  how you reach this host; repeat it for each one (default: the
#                             interface with the default route)
#   --config <file>           use this file instead. hostguard.example.toml explains every
#                             setting, and is the only way to set up a worker.
#   --binary <file>           the panoptes-hostguard program (default: next to this script)
#
# You can run it again at any time. It changes only what's different. It adds to your configuration, and
# only replaces it if you pass --config. Either way, the old one is kept as hostguard.toml.bak.
#
# It won't lock you out. Before it changes anything, it checks the configuration against
# this host, and stops if the guard would cover the interface that your SSH session or the
# default route uses. It doesn't give any interface an address: set up the VLAN interfaces first,
# with netplan or systemd-networkd. A card that only carries VLANs no longer holds up the host's start
# afterwards. If the host has AppArmor, it also loads the profile for the browser that takes screenshots.
set -euo pipefail

readonly unit=panoptes-hostguard.service
readonly unit_path=/etc/systemd/system/$unit
readonly program=/usr/local/sbin/panoptes-hostguard
readonly config=/etc/panoptes/hostguard.toml
readonly status_dir=/var/lib/panoptes-hostguard
readonly limits=$status_dir/limits-before.json
readonly table=panoptes_hostguard
readonly networks=/etc/systemd/network
readonly drop_in=50-panoptes.conf
readonly netplan=/etc/netplan/90-panoptes.yaml
readonly profile=/etc/apparmor.d/panoptes-browser
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
readonly here

say() { printf '%s\n' "$*"; }
die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

usage() { sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}"; }

need_host() {
	[[ $EUID -eq 0 ]] || die "run this as root, with sudo"
	[[ -d /run/systemd/system ]] || die "this host doesn't run systemd, which keeps the guard running"
	local tool
	for tool in systemctl install cmp mktemp sha256sum ip nft; do
		command -v "$tool" >/dev/null || die "$tool is missing; install it first (nft is in the package nftables)"
	done
}

# put MODE SOURCE TARGET: installs a file, unless it's there already. Whoever has the old
# file open keeps it. Sets changed=1 if it did anything.
put() {
	local mode=$1 source=$2 target=$3
	if cmp -s "$source" "$target"; then
		chmod "$mode" "$target"
		return
	fi
	install -m "$mode" "$source" "$target.new"
	mv -f "$target.new" "$target"
	changed=1
	say "installed $target"
}

# list NAME...: a TOML list of strings.
list() {
	local out="" name
	for name in "$@"; do
		# The program checks the names properly. This only keeps the file well formed.
		[[ $name =~ ^[A-Za-z0-9_.-]+$ ]] || die "'$name' isn't an interface name"
		out+="${out:+, }\"$name\""
	done
	printf '[%s]' "$out"
}

# new_config: writes a configuration from the options.
new_config() {
	local names
	if ((${#management[@]} == 0)); then
		mapfile -t management < <({
			ip -4 route show default
			ip -6 route show default
		} | sed -n 's/.* dev \([^ ]*\).*/\1/p' | sort -u)
		((${#management[@]})) || die "this host has no default route to tell the management interface by; name it with --management"
		say "taking ${management[*]} as the management interface, because the default route uses it" >&2
	fi
	say "# The host firewall guard's configuration, written by install.sh. After a change:"
	say "#   sudo panoptes-hostguard check && sudo systemctl restart panoptes-hostguard"
	say "# hostguard.example.toml explains every setting, and how to add a worker."
	names=$(list "${management[@]}")
	say "management_interfaces = $names"
	names=$(list "${vlans[@]}")
	say "vlan_interfaces = $names"
}

# runs_this_config: whether the guard started with the configuration as it is now. Someone
# may have edited it since.
runs_this_config() {
	local runs wants
	runs=$("$program" status 2>/dev/null | sed -n 's/^configuration //p')
	wants=$(sha256sum "$config" | cut -d' ' -f1)
	[[ $runs == "$wants" ]]
}

# note_user_namespaces: the worker's browser needs these. Nothing else does, so it isn't an error. AppArmor's own limit on them
# (kernel.apparmor_restrict_unprivileged_userns) doesn't hold for containers with Docker's usual profile.
note_user_namespaces() {
	local max
	max=$(cat /proc/sys/user/max_user_namespaces 2>/dev/null || echo 0)
	[[ $max != 0 ]] || say "note: user namespaces are off on this host (user.max_user_namespaces). A worker here can't take screenshots."
}

do_install() {
	local -a vlans=() management=()
	local new_file="" binary=$here/panoptes-hostguard no_vlans=0
	while (($#)); do
		case $1 in
		--vlan | --management | --config | --binary)
			[[ -n ${2:-} ]] || die "$1 needs a value"
			;;&
		--vlan) vlans+=("$2") && shift 2 ;;
		--management) management+=("$2") && shift 2 ;;
		--config) new_file=$2 && shift 2 ;;
		--binary) binary=$2 && shift 2 ;;
		--no-vlans) no_vlans=1 && shift ;;
		*) die "unknown option $1; see --help" ;;
		esac
	done
	need_host
	[[ $(uname -m) == x86_64 ]] || die "Panoptes only runs on x86-64"
	[[ -f $binary && -x $binary ]] || die "there's no program at $binary; pass --binary"
	[[ -f $here/$unit ]] || die "$unit is missing next to this script"
	((no_vlans == 0 || ${#vlans[@]} == 0)) || die "use either --vlan or --no-vlans"

	work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	local wanted=$work/hostguard.toml
	if [[ -n $new_file ]]; then
		((${#vlans[@]} + ${#management[@]} + no_vlans == 0)) || die "with --config, put the interfaces in the file"
		cp "$new_file" "$wanted"
	elif ((${#vlans[@]} + no_vlans)) || { ((${#management[@]})) && [[ -e $config ]]; }; then
		if [[ -e $config ]]; then
			cp "$config" "$wanted"
			local -a more=()
			local name
			for name in "${vlans[@]}"; do more+=(--vlan "$name"); done
			for name in "${management[@]}"; do more+=(--management "$name"); done
			((${#more[@]} == 0)) || "$binary" allow --config "$wanted" --file-only "${more[@]}" || die "nothing was changed"
		else
			new_config >"$wanted"
		fi
	elif ((${#management[@]})); then
		die "name the VLAN interfaces too, with --vlan, or pass --no-vlans"
	elif [[ -e $config ]]; then
		cp "$config" "$wanted"
	else
		die "there's no configuration yet. Name each VLAN interface with --vlan, or pass --config; see --help."
	fi

	# Nothing on the host has changed up to here, and nothing does if this fails.
	"$binary" check --config "$wanted" || die "nothing was changed"

	changed=0
	put 0755 "$binary" "$program"
	install -d -m 0755 "$(dirname "$config")"
	if [[ -e $config ]] && ! cmp -s "$wanted" "$config"; then
		cp -p "$config" "$config.bak"
		say "kept the old configuration as $config.bak"
	fi
	put 0644 "$wanted" "$config"
	local before=$changed
	changed=0
	put 0644 "$here/$unit" "$unit_path"
	# When systemd reads its settings anew, containers can lose the GPU that they use. So that's only if there's something new.
	if ((changed)) || ! systemctl is-enabled --quiet "$unit" 2>/dev/null; then
		systemctl daemon-reload
		systemctl enable --quiet "$unit"
		gpu_containers
	fi
	((before == 0)) || changed=1
	if ((changed)) || ! systemctl is-active --quiet "$unit" || ! runs_this_config; then
		# The rules stay in the kernel during a restart.
		systemctl restart "$unit" || {
			journalctl --unit "$unit" --lines 20 --no-pager >&2 || true
			die "the guard didn't start; see above. systemd keeps trying, and the eye doesn't collect until it works."
		}
	else
		say "nothing to change"
	fi
	"$program" status || die "the guard isn't in place; see: journalctl -u $unit"
	quiet_trunks
	browser_profile
	note_user_namespaces
}

# gpu_containers: names the running containers that use a GPU, and what gives it back to them.
gpu_containers() {
	command -v docker >/dev/null || return 0
	local found
	found=$(docker ps --quiet 2>/dev/null | xargs -r docker inspect --format '{{.Name}} {{.HostConfig.Runtime}} {{json .HostConfig.DeviceRequests}}' 2>/dev/null |
		awk '$2 == "nvidia" || tolower($0) ~ /"gpu"|nvidia\.com/ { sub("^/", "", $1); printf "%s%s", sep, $1; sep = " " }') || return 0
	[[ -z $found ]] || say "These containers use a GPU, and this gives it back to them: docker restart $found"
}

# quiet_trunks: a card that only carries VLANs waits for a router to give it an address, and the host waits for the card, two minutes at
# every start. So whatever sets up the network is told that this one gets none. It counts from the next start on, and nothing about the
# card changes now. netplan lists the cards to wait for itself, so there it takes a file of netplan's.
quiet_trunks() {
	systemctl is-active --quiet systemd-networkd && command -v networkctl >/dev/null || return 0
	local name trunk file kind lines=""
	while read -r name; do
		trunk=$(ip -o link show dev "$name" 2>/dev/null | sed -n 's/^[0-9]*: [^:@]*@\([^:]*\):.*/\1/p')
		[[ -n $trunk && -z $(ip -o address show dev "$trunk" scope global) ]] || continue
		file=$(networkctl status "$trunk" --no-pager 2>/dev/null | sed -n 's/^ *Network File: \(\/.*\.network\)$/\1/p')
		file=${file##*/}
		[[ -n $file ]] || continue
		if [[ $file == 10-netplan-* ]] && command -v netplan >/dev/null; then
			kind=ethernets
			[[ ! -e /sys/class/net/$trunk/bonding ]] || kind=bonds
			[[ ! -e /sys/class/net/$trunk/bridge ]] || kind=bridges
			file=${file#10-netplan-}
			# As netplan calls it, which can be another name than the card's.
			[[ $lines == *"    ${file%.network}: "* ]] || lines+="  $kind:"$'\n'"    ${file%.network}: {optional: true, accept-ra: false, link-local: []}"$'\n'
			continue
		fi
		changed=0
		cat >"$work/$drop_in" <<-EOF
			# Written by Panoptes' install.sh: $trunk only carries VLANs, so the host doesn't wait for it when it starts.
			[Link]
			RequiredForOnline=no
			[Network]
			IPv6AcceptRA=no
			LinkLocalAddressing=no
		EOF
		install -d -m 0755 "$networks/$file.d"
		put 0644 "$work/$drop_in" "$networks/$file.d/$drop_in"
	done < <("$program" status | sed -n 's/^guarded VLAN interfaces: \[\(.*\)\]$/\1/p' | tr ' ' '\n' | grep .)
	[[ -n $lines ]] || return 0
	{
		echo "# Written by Panoptes' install.sh: what's here only carries VLANs, so the host doesn't wait for it when it starts."
		printf 'network:\n  version: 2\n'
		# Each kind once.
		for kind in ethernets bonds bridges; do
			file=$(grep -A 1 -x "  $kind:" <<<"$lines" | grep '^    ' || true)
			[[ -z $file ]] || printf '  %s:\n%s\n' "$kind" "$file"
		done
	} >"$work/netplan.yaml"
	changed=0
	put 0600 "$work/netplan.yaml" "$netplan"
	# It only writes down what counts at the next start. If it doesn't take the file, that has to go.
	((changed == 0)) || netplan generate 2>/dev/null || { rm -f "$netplan" && netplan generate; }
}

# browser_profile: loads the AppArmor profile that lets the browser of a worker make its sandbox, and has a worker in this directory use
# it. A parser that's too old for it is on a system that doesn't restrict that.
browser_profile() {
	[[ $(cat /sys/module/apparmor/parameters/enabled 2>/dev/null) == Y ]] && command -v apparmor_parser >/dev/null || return 0
	[[ -f $here/apparmor-panoptes-browser ]] && apparmor_parser --skip-kernel-load --quiet "$here/apparmor-panoptes-browser" 2>/dev/null || return 0
	changed=0
	put 0644 "$here/apparmor-panoptes-browser" "$profile"
	apparmor_parser --replace "$profile" || return 0
	grep -qs '^PANOPTES_BROWSER_APPARMOR=' "$here/.env" || add_line "$here/.env" "PANOPTES_BROWSER_APPARMOR=panoptes-browser"
}

# add_line FILE LINE: adds a line of its own to a file, whose last one may have no end. It belongs to whoever has the directory.
add_line() {
	[[ ! -s $1 || -z $(tail -c 1 "$1") ]] || echo >>"$1"
	printf '%s\n' "$2" >>"$1"
	chown --reference="$(dirname "$1")" "$1"
}

# status_mounted: whether a container still has the directory for the status, as an eye does. Its mount point is the
# fifth field.
status_mounted() { cat /proc/[0-9]*/mountinfo 2>/dev/null | awk -v dir="$status_dir" '$5 == dir { found = 1 } END { exit !found }'; }

do_uninstall() {
	local purge=0
	while (($#)); do
		case $1 in
		--purge) purge=1 && shift ;;
		*) die "unknown option $1; see --help" ;;
		esac
	done
	need_host
	local raised=0 guarded=0
	[[ ! -e $limits ]] || raised=1
	# Whether there's a name in the list at the top, however it's written. The section [worker] only names some of these.
	[[ ! -e $config ]] || ! sed '/^\[/,$d; s/#.*//' "$config" | tr -d ' \t\n' | grep -qE "vlan_interfaces=\[[\"']" || guarded=1
	if [[ -e $unit_path ]]; then
		systemctl disable --now --quiet "$unit"
		rm -f "$unit_path"
		systemctl daemon-reload
	fi
	if nft list table inet "$table" >/dev/null 2>&1; then
		nft delete table inet "$table"
		say "removed the firewall rules"
		((guarded == 0)) || say "Nothing keeps this host's VLANs apart any more."
	fi
	if ((raised)); then
		# The service has done this when it stopped, unless it wasn't running.
		if [[ ! -e $limits ]] || "$program" restore-limits; then
			say "The kernel's limits for neighbors are what they were before, except for any that somebody else has changed since."
		else
			say "couldn't put back the kernel's limits for neighbors. They stay higher until this host restarts."
		fi
	fi
	rm -f "$program" "$status_dir/status.json" "$status_dir/configurations-passed" "$status_dir/last-good.toml" "$limits"
	rm -f "$networks"/*.network.d/"$drop_in"
	rmdir "$networks"/*.network.d 2>/dev/null || true
	if [[ -e $netplan ]]; then
		rm -f "$netplan"
		netplan generate 2>/dev/null || true
	fi
	if ((purge)); then
		if [[ -e $profile ]]; then
			# A worker that's still told to use it wouldn't start any more.
			[[ ! -e $here/.env ]] || sed -i '/^PANOPTES_BROWSER_APPARMOR=panoptes-browser$/d' "$here/.env"
			apparmor_parser --remove "$profile" 2>/dev/null || true
			rm -f "$profile"
		fi
		rm -f "$config" "$config.bak"
		rmdir "$(dirname "$config")" 2>/dev/null || true
		say "removed the configuration"
		# An eye that's running would go on looking at the deleted one, also once there's a guard again.
		if status_mounted; then
			say "kept the empty directory $status_dir, because an eye is still using it. Stop the eye first to have it removed."
		else
			rmdir "$status_dir" 2>/dev/null || true
		fi
	elif [[ -e $config ]]; then
		say "kept $config; --purge removes it"
	fi
	((guarded == 0)) || say "The VLAN interfaces keep their ARP settings (arp_ignore and arp_announce) until the next restart."
	say "An eye on this host doesn't collect without the guard."
}

main() {
	case ${1:-} in
	-h | --help | help) usage ;;
	uninstall) shift && do_uninstall "$@" ;;
	*) do_install "$@" ;;
	esac
}
main "$@"
