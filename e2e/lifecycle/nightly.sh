#!/usr/bin/env bash
# Nobody has asked for a backup, and there has to be one: whole, for whoever has the installation, and with a key that only they see.
# common.sh says how to run this.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"
deploy=$E2E_TREE/deploy/compose to=$E2E_STACK/backups

newest() { find "$to" -maxdepth 1 -type f -name 'panoptes-*Z.backup' | sort | tail -n 1; }
# after FILE: waits until there's a newer backup than that.
after() {
	local n
	for ((n = 0; n < 45; n++)); do
		[[ $(newest) == "$1" ]] || return 0
		sleep 2
	done
	compose logs --no-color backup backup-keys backup-program >&2
	echo "there's no backup after $1" >&2
	return 1
}

step "waiting for the first backup"
after ""
file=$(newest)
[[ $(stat -c '%u %a' "$file") == "$(id -u) 600" ]] || { echo "it isn't for its owner alone: $(stat -c '%u %a' "$file")" >&2 && exit 1; }

step "opening it with the key"
key=$("$deploy/backup.sh" --dir "$E2E_STACK" --show-key)
[[ $key == AGE-SECRET-KEY-PQ-1* ]] || { echo "--show-key shows no key" >&2 && exit 1; }
compose logs --no-color backup >"$E2E_OUT/nightly.log" 2>&1
! grep -q AGE-SECRET-KEY "$E2E_OUT/nightly.log" || { echo "its log has the key" >&2 && exit 1; }
image=$(compose config --images panoptes | grep -E '/panoptes(:|@)' | head -n 1)
open() { tar -xOf "$file" "$1" | PANOPTES_BACKUP_KEY=$key docker run --rm --interactive --log-driver none --network none --env PANOPTES_BACKUP_KEY "$image" unseal; }
open settings | tar -tf - >"$E2E_OUT/settings.txt"
open settings | tar -xOf - about >"$E2E_OUT/about.txt"
open bus | tar -tf - >"$E2E_OUT/bus.txt"
open database >"$E2E_OUT/database.dump"
# restore.sh gets the images of that version, if they aren't there.
runs=$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$(compose ps --quiet panoptes)")
grep -qxF "version=$runs" "$E2E_OUT/about.txt" || { echo "it says that it's from $(grep ^version= "$E2E_OUT/about.txt"), and $runs is running" >&2 && exit 1; }
grep -qx .env "$E2E_OUT/settings.txt" && grep -qx secrets/secrets_key "$E2E_OUT/settings.txt" || { echo "the settings are missing" >&2 && exit 1; }
# The same directories as in a backup that's made by hand.
"$deploy/backup.sh" --dir "$E2E_STACK" --to "$E2E_OUT/by-hand" >/dev/null 2>&1
file=$(find "$E2E_OUT/by-hand" -name '*.backup') && open bus | tar -tf - >"$E2E_OUT/bus-by-hand.txt"
clean() { sed 's|^\./||' "$1" | grep -v '^$' | sort; }
diff <(clean "$E2E_OUT/bus.txt") <(clean "$E2E_OUT/bus-by-hand.txt") || { echo "it has other keys of the bus than one by hand" >&2 && exit 1; }
[[ $(head -c 5 "$E2E_OUT/database.dump") == PGDMP ]] || { echo "the database isn't a dump" >&2 && exit 1; }

step "what's excluded is in it"
# A new installation makes its first backup before anybody has written that down. By hand and at night, it's the same.
in_volume() { docker run --rm --network none --user 65532:65532 --volume "${COMPOSE_PROJECT_NAME}_deletions:/volume" --entrypoint sh "$(compose config --images postgres | head -n 1)" -c "$1"; }
for ((n = 0; n < 60; n++)); do
	[[ -z $(in_volume "find /volume -name '*.limits'") ]] || break
	sleep 5
done
in_volume "ls /volume" >"$E2E_OUT/deletions.txt"

step "the next one"
last=$(newest)
sleep 65
[[ $(newest) == "$last" ]] || { echo "it makes one after the other" >&2 && exit 1; }
# As if that had been the day before yesterday.
mv -- "$last" "$to/panoptes-$(date -u -d '2 days ago' +%Y%m%dT%H%M%SZ).backup"
after "$(newest)"
healthy nightly
file=$(newest) && open limits | tar -tf - | sed 's|^\./||' >"$E2E_OUT/limits.txt"
"$deploy/backup.sh" --dir "$E2E_STACK" --to "$E2E_OUT/limits-by-hand" >/dev/null 2>&1
file=$(find "$E2E_OUT/limits-by-hand" -name '*.backup') && open limits | tar -tf - | sed 's|^\./||' >"$E2E_OUT/limits-by-hand.txt"
for one in limits limits-by-hand; do
	diff <(grep '\.limits$' "$E2E_OUT/deletions.txt") "$E2E_OUT/$one.txt" && [[ -s $E2E_OUT/$one.txt ]] || { echo "what's excluded isn't in the backup, or there's more ($one)" >&2 && exit 1; }
done

step "going back to it"
printf '%s\n' "$key" >"$E2E_OUT/key"
"$deploy/restore.sh" "$(newest)" --key-file "$E2E_OUT/key" --dir "$E2E_STACK" --replace >"$E2E_OUT/restore.log" 2>&1 || { tail -n 20 "$E2E_OUT/restore.log" >&2 && exit 1; }
compose exec --no-TTY postgres psql -U panoptes_owner -d panoptes -Atqc "SELECT count(*) > 0 FROM devices" | grep -qx t || { echo "no device is back" >&2 && exit 1; }
# The search index is built anew after a restore, which takes a moment.
for ((n = 0; n < 24; n++)); do
	! healthy restored 2>/dev/null || break
	sleep 5
done
healthy restored
# The restore has put other secrets in the place of those that the service had, and it has to go by these.
last=$(newest)
mv -- "$last" "$to/panoptes-$(date -u -d '3 days ago' +%Y%m%dT%H%M%SZ).backup"
after "$(newest)"
file=$(newest)
open settings | tar -xOf - .env | grep -q "^PANOPTES_SEARCH_REBUILD='restored" || { echo "after the restore, it goes by the settings from before" >&2 && exit 1; }
seen=$(compose exec --no-TTY backup stat -c %i "$E2E_STACK/secrets")
[[ $seen == "$(stat -c %i "$E2E_STACK/secrets")" ]] || { echo "after the restore, it goes by the secrets from before" >&2 && exit 1; }
step "the nightly backup works"
