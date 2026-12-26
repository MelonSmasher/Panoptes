#!/usr/bin/env bash
# Runs in the service "backup": makes a backup each time that PANOPTES_BACKUP_AT has passed since the last one. If this host was off at
# that time, that's as soon as it's back, and on a new installation it's right away.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
to=$PANOPTES_BACKUP_DIR dir=$(cd -- "$PANOPTES_SECRETS_DIR/.." && pwd)
trap 'exit 0' TERM INT

# newest: when the newest backup was made, in seconds. Their names say so, in UTC.
newest() {
	local at
	at=$(find "$to" -maxdepth 1 -type f -name 'panoptes-*Z.backup' -printf '%f\n' | sed -nE 's/^panoptes-([0-9]{8})T([0-9]{2})([0-9]{2})([0-9]{2})Z\.backup$/\1 \2:\3:\4 UTC/p' | sort | tail -n 1)
	[[ -n $at ]] && date -d "$at" +%s || echo 0
}

# due: when the last backup should have been made, in seconds.
due() {
	local day at
	for day in today yesterday "2 days ago"; do
		# On the night when the clocks go forward, that time may not exist.
		at=$(date -d "$(date -d "$day" +%F) $PANOPTES_BACKUP_AT" +%s 2>/dev/null) || continue
		((at > $(date +%s))) || { echo "$at" && return; }
	done
	echo "PANOPTES_BACKUP_AT is $PANOPTES_BACKUP_AT, and has to be a time such as 02:30" >&2
	return 1
}

while :; do
	wait=60
	if last=$(due) && (($(newest) < last)); then
		# One that was cut off, such as by a restart of this host.
		find "$to" -maxdepth 1 -name '.unfinished.*' -mmin +1440 -exec rm -rf -- {} +
		"$here/backup.sh" --dir "$dir" --to "$to" --keep "$PANOPTES_BACKUP_KEEP" || {
			echo "there's no backup, and it tries again in 10 minutes" >&2
			wait=600
		}
	fi
	sleep "$wait" &
	wait "$!"
done
