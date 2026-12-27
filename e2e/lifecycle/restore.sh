#!/usr/bin/env bash
# Backs up an installation, loses all of it but the eye, and restores it. The eye has to carry on
# without being told anything. common.sh says how to run this.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
deploy=$E2E_TREE/deploy/compose

in_database() { compose exec --no-TTY postgres psql -U panoptes_owner -d panoptes -Atqc "$1"; }

lifecycle before
# There's no page to turn this on yet.
in_database "INSERT INTO deletion_settings (org_id, by_hand, set_at) SELECT org_id, true, now() FROM organizations"
lifecycle mergebefore
# The result of a scan that's under way at the backup never gets to the restored database. That waits for it for minutes, and scans
# nothing there meanwhile.
for ((n = 0; n < 60; n++)); do
	[[ $(in_database "SELECT count(*) FROM enrichment_jobs WHERE finished_at IS NULL") != 0 ]] || break
	sleep 2
done
step "backing up"
file=$("$deploy/backup.sh" --dir "$E2E_STACK" --to "$E2E_OUT/backups" --keep 1)
"$deploy/backup.sh" --dir "$E2E_STACK" --show-key >"$E2E_OUT/key"
lifecycle meanwhile
lifecycle deletemeanwhile
lifecycle excludemeanwhile
# What was deleted after the backup: the first one alone, and the second one, which has another host as a part of it in the backup.
mapfile -t deleted < <(in_database "SELECT device_id FROM deleted_devices ORDER BY deleted_at")
((${#deleted[@]} == 2)) || { echo "deleted were: ${deleted[*]}" >&2 && exit 1; }

# still_deleted SAID: the first one is deleted again by itself. The second one isn't, because nobody has ever deleted its part. The log
# says so the first time. After that, it's a device like any other, so a second restore has nothing to say about it.
still_deleted() {
	local state="" n
	for ((n = 0; n < 60; n++)); do
		state=$(in_database "SELECT count(*) FILTER (WHERE device_id = '${deleted[0]}') || ' ' || count(*) FILTER (WHERE device_id = '${deleted[1]}') || ' ' || count(*) FILTER (WHERE merged_into = '${deleted[1]}')
			|| ' ' || (SELECT coalesce(string_agg(how, ','), 'nothing deleted') FROM deleted_devices) FROM devices")
		[[ $state != "0 1 1 again" ]] || break
		sleep 5
	done
	[[ $state == "0 1 1 again" ]] || { echo "after the restore, there are (the first, the second, its part, how): $state" >&2 && return 1; }
	grep -c "a restore has brought back a device that was deleted.*${deleted[1]}" "$E2E_OUT/restore.log" >"$E2E_OUT/said" || true
	[[ $(<"$E2E_OUT/said") == "$1" ]] || { echo "the log says it $(<"$E2E_OUT/said") times that the second one is back, want $1" >&2 && return 1; }
}

step "losing everything but the backup, its key and the eye"
mapfile -t lost < <(compose config --services | grep -Ex 'panoptes|enrollment|nats-auth|nats|nats-volume|nats-disk|migrate|postgres|postgres-disk|opensearch|vulndata|backup|backup-keys|backup-program')
compose --profile search rm --stop --force --volumes "${lost[@]}"
for name in postgres nats nats-auth opensearch uploads blobs backup-keys backup-program; do docker volume rm "${COMPOSE_PROJECT_NAME}_$name" >/dev/null; done
rm -rf -- "$E2E_STACK/.env" "$E2E_STACK/secrets"

step "restoring"
"$deploy/restore.sh" "$file" --key-file "$E2E_OUT/key" --dir "$E2E_STACK" 2>&1 | tee "$E2E_OUT/restore.log"
still_deleted 1
lifecycle excluded
lifecycle after

step "restoring over what's there"
# Everything that was collected has to go, screenshots too. So each volume that Compose knows gets a
# file, whatever the profile. deploy/compose/backup_test.go says why some volumes stay.
stays=" browser decoder deletions eye logos ocr worker "
helper=$(compose config --images postgres | head -n 1)
there() { docker volume inspect "${COMPOSE_PROJECT_NAME}_$1" >/dev/null 2>&1; }
in_volume() { docker run --rm --network none --user 0:0 --volume "${COMPOSE_PROJECT_NAME}_$1:/volume" --entrypoint sh "$helper" -c "$2"; }
mapfile -t volumes < <(COMPOSE_FILE=$deploy/compose.yaml compose --profile '*' config --volumes)
[[ " ${volumes[*]} " == *" uploads "* && " ${volumes[*]} " == *" blobs "* ]] || { echo "Compose says that the volumes are: ${volumes[*]}" >&2 && exit 1; }
marked=()
for name in "${volumes[@]}"; do
	there "$name" || continue
	in_volume "$name" 'echo "from before" >/volume/before-replace'
	marked+=("$name")
done
mapfile -t old < <(compose ps --all --quiet panoptes enrollment)

"$deploy/restore.sh" "$file" --key-file "$E2E_OUT/key" --dir "$E2E_STACK" --replace 2>&1 | tee "$E2E_OUT/restore.log"

wrong=0
for name in "${marked[@]}"; do
	kept=no
	! there "$name" || ! in_volume "$name" 'test -e /volume/before-replace' || kept=yes
	want=no
	[[ $stays != *" $name "* ]] || want=yes
	[[ $kept == "$want" ]] || { echo "the volume $name has what was in it before: $kept, want $want" >&2 && wrong=1; }
	[[ $kept == no ]] || in_volume "$name" 'rm /volume/before-replace'
done
for id in "${old[@]}"; do
	! docker container inspect "$id" >/dev/null 2>&1 || { echo "the container $id is from before, and still there" >&2 && wrong=1; }
done
((${#old[@]} == 2 && wrong == 0)) || exit 1
still_deleted 0
lifecycle excluded
lifecycle after

restore_on_new_host() {
	local name owner
	compose --profile search rm --stop --force --volumes "${lost[@]}"
	for name in postgres nats nats-auth opensearch uploads blobs backup-keys backup-program deletions; do docker volume rm "${COMPOSE_PROJECT_NAME}_$name" >/dev/null; done
	rm -rf -- "$E2E_STACK/.env" "$E2E_STACK/secrets"
	"$deploy/restore.sh" "$1" --key-file "$E2E_OUT/key" --dir "$E2E_STACK" 2>&1 | tee "$E2E_OUT/restore.log"
	owner=$(in_volume deletions 'stat -c "%u %a" /volume')
	[[ $owner == "65532 700" ]] || { echo "the new volume of deletions belongs to $owner" >&2 && exit 1; }
	[[ -z $(in_volume deletions 'ls -a /volume | grep -E "^[.]limits-undo$|[.]limits[.](backup($|-)|selected-)" || true') ]] || { echo "staged restrictions were left behind" >&2 && exit 1; }
	lifecycle excluded
}

# The backup next to this one is newer, and has the exclusion that this one doesn't know.
step "restoring on a new host, next to a newer backup"
newer=$("$deploy/backup.sh" --dir "$E2E_STACK" --to "$(dirname -- "$file")")
[[ $newer > $file ]] || { echo "$newer isn't newer than $file" >&2 && exit 1; }
restore_on_new_host "$file"
grep -qF "excluded or turned off in ${newer##*/}" "$E2E_OUT/restore.log" || { echo "it doesn't say that it goes by the newer one" >&2 && exit 1; }

step "restoring the most recent backup on a new host"
restore_on_new_host "$newer"
grep -qF "limits from the selected backup" "$E2E_OUT/restore.log" || { echo "the selected backup's restrictions were skipped" >&2 && exit 1; }
