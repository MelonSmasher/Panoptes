#!/usr/bin/env bash
# What setup.sh does to a host, on a real one. Never run it on a host that somebody uses.
#
#   deploy/vm/boots.sh --run deploy/vm/setup-guest.sh --with deploy/compose ubuntu-24.04 debian-13
set -euo pipefail
failed=0
fail() {
	printf 'FAIL: %s\n' "$*"
	failed=1
}
has() { [[ $1 == *"$2"* ]] || fail "$3; it says: $1"; }
hasnt() { [[ $1 != *"$2"* ]] || fail "$3; it says: $1"; }
tree=~/panoptes/deploy/compose
low() { sudo rm -f /etc/sysctl.d/99-panoptes.conf && sudo sysctl -qw vm.max_map_count=65530; }
count() { cat /proc/sys/vm/max_map_count; } # sysctl is only in the PATH of root on Debian

if [[ $1 == again ]]; then
	[[ $(count) == 262144 ]] || fail "after a restart, vm.max_map_count is $(count)"
	exit "$failed"
fi

# Somebody with a strict umask, whose sudo asks for nothing.
umask 077
mkdir -p ~/panoptes/deploy
cp -R --no-preserve=mode /share/with "$tree"
chmod +x "$tree"/*.sh
[[ $(stat -c %a "$tree/nats/nats-server.conf") == 600 ]] || fail "the umask did nothing, so this is no test"
low
said=$("$tree/setup.sh" --dir ~/a --address 192.0.2.10 2>&1) || fail "setup.sh fails: $said"
[[ $(count) == 262144 ]] || fail "vm.max_map_count is $(count)"
has "$said" "vm.max_map_count is 262144 now" "it doesn't say that it has raised vm.max_map_count"
has "$said" "every night at 02:30" "it doesn't say when the backups are made"
sudo -u nobody test -r /etc/hostname || fail "nobody can read nothing at all, so this is no test"
[[ $(stat -c %a "$tree/nats") == 755 && $(stat -c %a "$tree/nats/nats-server.conf") == 644 ]] || fail "NATS can't read its settings"

# Somebody whose sudo wants a password. Without a terminal, it only says what to do.
sudo useradd --create-home --shell /bin/bash other
theirs=$(getent passwd other | cut -d: -f6)
echo 'other:not-a-secret' | sudo chpasswd
echo 'other ALL=(ALL) ALL' | sudo tee /etc/sudoers.d/other >/dev/null
sudo cp -R "$tree" "$theirs/compose" && sudo chown -R other: "$theirs/compose"
low
said=$(sudo -u other -i "$theirs/compose/setup.sh" --dir "$theirs/a" --address 192.0.2.10 2>&1 </dev/null) || fail "without a terminal, setup.sh fails: $said"
has "$said" "sudo tee /etc/sysctl.d/99-panoptes.conf && sudo sysctl -p" "without a terminal, the command is missing"
[[ $(count) == 65530 ]] || fail "without a password, vm.max_map_count is $(count)"
sudo test -f "$theirs/a/.env" || fail "without a password, there are no settings"
# In a terminal, sudo asks, and it goes on.
said=$({ sleep 4 && echo not-a-secret; } | sudo -u other -i script -qec "$theirs/compose/setup.sh --dir $theirs/b --address 192.0.2.10" /dev/null 2>&1) || fail "in a terminal, setup.sh fails: $said"
[[ $(count) == 262144 ]] || fail "with the password, vm.max_map_count is $(count); it says: $said"

# Somebody who has a timer for backups.
printf '[Service]\nType=oneshot\nExecStart=/bin/true\n' | sudo tee /etc/systemd/system/panoptes-backup.service >/dev/null
printf '[Timer]\nOnCalendar=02:30\n[Install]\nWantedBy=timers.target\n' | sudo tee /etc/systemd/system/panoptes-backup.timer >/dev/null
sudo systemctl daemon-reload && sudo systemctl enable --quiet panoptes-backup.timer
said=$("$tree/setup.sh" --dir ~/b --address 192.0.2.10 2>&1) || fail "with a timer, setup.sh fails: $said"
has "$said" "backups are made by panoptes-backup.timer already" "it doesn't notice the timer"
hasnt "$said" "every night" "there are two backups every night"
! grep -q "COMPOSE_PROFILES=.*backup" ~/b/.env || fail "the service is on, next to the timer"
sudo systemctl disable --quiet panoptes-backup.timer
said=$("$tree/setup.sh" --dir ~/b 2>&1) || fail "without the timer, setup.sh fails: $said"
has "$said" "every night" "once the timer is gone, nobody makes backups"

# The guard's install.sh has loaded the profile for the browser, and somebody takes it off again. A profile of their own stays.
apparmor() { sed -n "s/^PANOPTES_BROWSER_APPARMOR=//p" ~/c/.env; }
"$tree/setup.sh" --dir ~/c --address 192.0.2.10 --worker --screenshots >/dev/null 2>&1 || fail "with --screenshots, setup.sh fails"
[[ -z $(apparmor) ]] || fail "there's no profile, and it names $(apparmor)"
sudo touch /etc/apparmor.d/panoptes-browser
"$tree/setup.sh" --dir ~/c >/dev/null 2>&1
[[ $(apparmor) == "'panoptes-browser'" ]] || fail "the profile is there, and it names $(apparmor)"
sudo rm /etc/apparmor.d/panoptes-browser
"$tree/setup.sh" --dir ~/c >/dev/null 2>&1
[[ $(apparmor) == "''" ]] || fail "the profile is gone, and it still names $(apparmor)"
sed -i "s/^PANOPTES_BROWSER_APPARMOR=.*/PANOPTES_BROWSER_APPARMOR='mine'/" ~/c/.env
"$tree/setup.sh" --dir ~/c >/dev/null 2>&1
[[ $(apparmor) == "'mine'" ]] || fail "somebody's own profile isn't named any more, but $(apparmor)"
exit "$failed"
