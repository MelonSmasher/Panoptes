#!/usr/bin/env bash
# The part of boots.sh that runs in the VM, as root. Never run it on a real host.
#
#   install           what the scenarios need, from the internet
#   setup WHAT...     switch on the firewall and Docker, if they're in the list
#   before            note how the system starts without hostguard
#   hostguard WHAT... install hostguard with its own installer, and break it if that's in the list
#   check good|fallback|bad    whether this start went well; the last line has the times
#   flush WHAT...     have the firewalls and Docker load their rules again, in every way they have, and
#                     see how long hostguard's are away
set -euo pipefail
state=/opt/boots
has() { [[ " ${what[*]} " == *" $1 "* ]]; }
at() { systemctl show "$2" --property "$1" --value; } # PROPERTY UNIT: microseconds since the start
seconds() { awk -v t="$1" 'BEGIN { printf "%.1f", t / 1e6 }'; }
# systemd says this before the journal runs, so the journal has it from the kernel's log, and not as
# something that process 1 has said.
cycles() { journalctl --boot --output cat | grep -oE '[^ ]+: (Found (ordering cycle|dependency) on [^ ]+|Job [^ ]+ deleted to break ordering cycle)' | sort -u || true; }
failures() { systemctl list-units --state=failed --plain --no-legend | awk '{print $1}' | grep -v '^panoptes-hostguard' | sort || true; }
nic() { ip -o -4 route show default | sed -n '1s/.* dev \([^ ]*\).*/\1/p'; }

command=$1
shift
what=("$@")
case $command in
install)
	export DEBIAN_FRONTEND=noninteractive
	systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service >/dev/null 2>&1 || true
	apt-get update -qq
	apt-get install -y -qq nftables iptables ufw firewalld docker.io >/dev/null
	# This one and ufw can't be installed together.
	apt-get install -y -qq --download-only iptables-persistent netfilter-persistent >/dev/null
	systemctl disable --now nftables ufw firewalld docker docker.socket containerd >/dev/null 2>&1 || true
	ufw --force disable >/dev/null
	;;
setup)
	mkdir -p "$state"
	cp /share/boots-guest.sh "$state/guest.sh"
	cp -R /share/eye-host "$state/"
	# A VLAN for hostguard to guard, as docs/install.md says.
	if command -v netplan >/dev/null; then
		cat >/etc/netplan/60-vlan.yaml <<-EOT
			network:
			  version: 2
			  vlans:
			    vlan10: {id: 10, link: $(nic), addresses: [192.0.2.2/24], accept-ra: false}
		EOT
		chmod 0600 /etc/netplan/60-vlan.yaml
		netplan apply
	else
		echo "this system has no netplan" >&2
		exit 1
	fi
	if has nftables; then systemctl enable nftables; fi
	if has ufw; then
		ufw allow 22/tcp
		ufw --force enable
		systemctl enable ufw
	fi
	if has firewalld; then systemctl enable firewalld; fi
	if has netfilter-persistent; then
		DEBIAN_FRONTEND=noninteractive apt-get install -y --no-download iptables-persistent netfilter-persistent
		systemctl enable netfilter-persistent
	fi
	if has docker; then systemctl enable docker containerd; fi
	;;
before)
	failures >"$state/failures"
	cycles >"$state/cycles"
	if [[ -s $state/cycles ]]; then
		echo "note  these services wait for each other without hostguard already:"
		grep -v 'Found dep' "$state/cycles" | sed 's/^/        /'
	fi
	;;
hostguard)
	"$state/eye-host/install.sh" --vlan vlan10
	program=/usr/local/sbin/panoptes-hostguard
	cp "$program" "$state/hostguard"
	replace() {
		printf '%s\n' "$@" >"$state/fake"
		install -m 0755 "$state/fake" "$program.new"
		mv "$program.new" "$program"
	}
	if has crashes; then replace '#!/bin/sh' 'kill -SEGV $$'; fi
	if has hangs; then replace '#!/bin/bash' 'trap "" TERM INT' 'while :; do sleep 1; done'; fi
	if has bad-config; then
		sha256sum /etc/panoptes/hostguard.toml | cut -d' ' -f1 >"$state/good.sha256"
		echo 'this is not = [a configuration' >/etc/panoptes/hostguard.toml
	fi
	;;
check)
	expect=$1 bad=0
	fail() {
		printf '%s\n' "$*"
		bad=1
	}
	# Services that hang are tried forever, so this can't wait until systemd says that it's done.
	for _ in {1..90}; do
		[[ $(at ActiveState multi-user.target) != active ]] || break
		sleep 1
	done
	[[ $(at ActiveState multi-user.target) == active ]] || fail "multi-user.target isn't reached"
	if [[ ! -s $state/cycles ]]; then
		[[ -z $(cycles) ]] || fail "services wait for each other, and don't without hostguard:" "$(cycles)"
	elif [[ $(cycles) == *panoptes* ]]; then
		fail "hostguard is one of those that wait for each other:" "$(cycles)"
	fi
	new=$(comm -13 "$state/failures" <(failures))
	[[ -z $new ]] || fail "these failed, and don't without hostguard: ${new//$'\n'/ }"
	[[ -n $(ss -Hltn 'sport = :22') ]] || fail "nothing listens for SSH"
	[[ -n $(nic) ]] || fail "there's no default route"
	[[ $(ip -4 -o address show vlan10 2>&1) == *" 192.0.2.2/"* ]] || fail "vlan10 has no address"
	if [[ $(systemctl is-enabled docker 2>/dev/null) == enabled ]]; then
		docker info >/dev/null 2>&1 || fail "Docker doesn't run"
	fi
	network=$(at InactiveExitTimestampMonotonic systemd-networkd.service)
	guard=$(at ActiveEnterTimestampMonotonic panoptes-hostguard.service)
	if [[ $expect == good || $expect == fallback ]]; then
		report=$("$state/hostguard" status 2>&1) || fail "hostguard isn't in place: $report"
		if [[ $expect == fallback ]]; then
			grep -Fxq "configuration $(<"$state/good.sha256")" <<<"$report" || fail "hostguard didn't keep the last good configuration"
			grep -Fq "the configuration's file isn't in use:" <<<"$report" || fail "hostguard didn't report the rejected configuration"
		fi
		nft list table inet panoptes_hostguard >/dev/null 2>&1 || fail "its rules aren't there"
		((guard > 0 && network > 0 && guard <= network)) || fail "the network started $(seconds "$network") s after the system, and hostguard was ready after $(seconds "$guard") s"
	else
		! "$state/hostguard" status >/dev/null 2>&1 || fail "hostguard says that it's in place"
	fi
	echo "hostguard ready after $(seconds "$guard") s, the network starts after $(seconds "$network") s, multi-user.target after $(seconds "$(at ActiveEnterTimestampMonotonic multi-user.target)") s"
	exit "$bad"
	;;
flush)
	bad=0
	there() { nft list table inet panoptes_hostguard >/dev/null 2>&1; }
	try() { # COMMAND...
		local away
		touch "$state/watching"
		while [[ -e $state/watching ]]; do there || date +%s%N; done >"$state/away" &
		sleep 0.2
		"$@" >/dev/null 2>&1 || {
			echo "FAIL: $* doesn't work"
			bad=1
		}
		sleep 3
		rm "$state/watching"
		wait
		away=$(awk 'NR == 1 { first = $1 } END { print NR ? int(($1 - first) / 1e6) + 1 : 0 }' "$state/away")
		if ! there || ! "$state/hostguard" status >/dev/null 2>&1; then
			echo "FAIL: 3 s after $*, hostguard's rules aren't back"
			bad=1
		elif ((away > 1000)); then
			echo "FAIL: after $*, hostguard's rules were away for $away ms"
			bad=1
		elif ((away)); then
			echo "$*: hostguard's rules were away for $away ms"
		else
			echo "$*: hostguard's rules stayed"
		fi
	}
	if has nftables; then
		try systemctl restart nftables
		try systemctl reload nftables
	fi
	if has ufw; then
		try ufw reload
		try systemctl restart ufw
	fi
	if has firewalld; then
		try firewall-cmd --reload
		try firewall-cmd --complete-reload
		try systemctl restart firewalld
	fi
	if has netfilter-persistent; then
		try netfilter-persistent reload
		try netfilter-persistent flush
		try systemctl restart netfilter-persistent
	fi
	if has docker; then try systemctl restart docker; fi
	try nft flush ruleset
	exit "$bad"
	;;
esac
