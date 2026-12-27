#!/usr/bin/env bash
# Brings an installation back from a file that backup.sh made, on the same host or on a new one.
# A new host needs the source and the images first: docs/install.md, steps 1 and 3.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

access_warning() {
	cat <<'EOT'
Warning! Restoring can reactivate accounts, API keys and notification channels
removed since the backup. Enabled channels can receive the restore notice
as soon as services start. If access or recipients have changed, restrict
access to recovery administrators and block obsolete destinations before
restoring.
EOT
}

usage() {
	cat <<'EOT'
usage: restore.sh <file> [--key-file <file>] [--replace] [--address <address>]
                  [--name <DNS name>]... [--dir <directory>]

  --key-file  Where the backup's key is. Without it, restore.sh asks.
  --replace   There's an installation here already: delete its data, and restore this in
              its place. Its settings and secrets are kept in a directory next to them.
  --address   This host's management address, if it isn't the one that the backup is from. Eyes
              and workers that go by the old address have to enroll again then.
  --name      As for setup.sh.
  --dir       Where .env and secrets/ go. Default: next to this script.

Eyes and workers enrolled since the backup have to enroll again. On the same host,
exclusions and what else keeps eyes and workers away are as they were last.

EOT
	access_warning
}

file="" key_file="" replace=false setup=() arguments=("$@")
while (($#)); do
	case $1 in
	--key-file | --address | --name | --dir)
		[[ -n ${2:-} ]] || die "$1 needs a value"
		case $1 in
		--key-file) key_file=$2 ;;
		--dir) dir=$2 ;;
		*) setup+=("$1" "$2") ;;
		esac
		shift 2
		;;
	--replace) replace=true && shift ;;
	-h | --help) usage && exit 0 ;;
	-*) usage >&2 && exit 2 ;;
	*)
		[[ -z $file ]] || { usage >&2 && exit 2; }
		file=$1
		shift
		;;
	esac
done
[[ -n $file ]] || { usage >&2 && exit 2; }
[[ -r $file ]] || die "can't read $file"
file=$(realpath -- "$file")
[[ -z $key_file || -r $key_file ]] || die "can't read $key_file"
use_dir
need_docker

parts=(settings bus roles database)
have=$(tar -tf "$file" 2>/dev/null) || die "$file isn't a backup"
for name in "${parts[@]}"; do
	grep -qx "$name" <<<"$have" || die "$file isn't a backup: it has no part $name"
done
there=false
[[ ! -e $env_file && ! -e $secrets ]] || there=true
if $there && ! $replace; then
	die "there's an installation in $dir already. --replace deletes its data and restores this in its place."
fi

# Warn before asking for the key or handing the restore to another version.
access_warning >&2
$there || settle "${arguments[@]}"

stage=$(mktemp -d "$dir/.restoring.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
if [[ -n ${PANOPTES_RESTORE_KEY:-} ]]; then
	# This has started itself again, in another version.
	key=$PANOPTES_RESTORE_KEY
	unset PANOPTES_RESTORE_KEY
elif [[ -n $key_file ]]; then
	key=$(<"$key_file")
else
	[[ -t 0 ]] || die "there's nobody to ask for the key. Use --key-file."
	read -rsp "The backup's key: " key
	say ""
fi

top=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null) && version=$(git -C "$top" rev-parse HEAD 2>/dev/null) || version=""
if [[ -n ${PANOPTES_BACKUP_IMAGE:-} ]]; then
	# upgrade.sh sets this when it returns to a version that can't open backups yet.
	program_image=$PANOPTES_BACKUP_IMAGE
else
	program_image=$(image)
fi
# Any version can open a backup. If none is here, it's the one of this very source, or else the newest.
if ! docker image inspect "$program_image" >/dev/null 2>&1; then
	say "downloading the image of the central services"
	own=${program_image%:*}:sha-${version:0:12}
	if [[ -n $version ]] && pulled "$own" "$version"; then
		docker tag "$own" "$program_image"
		drop "$own"
	else
		docker pull --quiet "$program_image" </dev/null >/dev/null || die "the image $program_image isn't there, and can't be downloaded. docs/install.md, step 3, says how to build it."
	fi
fi

part() { tar -xOf "$file" "$1" | program "$key" unseal; }

# All of it, before anything here changes.
say "checking the backup"
# With their permissions: the containers' own users have to be able to read the secrets.
part settings | tar -C "$stage" --preserve-permissions -xf - 2>/dev/null || die "can't open the backup. Is that the key that backup.sh showed for it?"
for name in bus roles database; do
	part "$name" >/dev/null || die "can't open the backup's part $name"
done
# Older archives predate this part. Check it before removing anything on this host.
mkdir -m 0700 -- "$stage/selected"
if grep -qx limits <<<"$have"; then
	part limits | tar -C "$stage/selected" -xif - 2>/dev/null || die "can't open the backup's part limits"
fi
about() { sed -n "s/^$1=//p" "$stage/about"; }
[[ $(about format) == 1 ]] || die "this backup is from a newer version, which has its own restore.sh"
say "it's from $(about made)"

# version_for VERSION SCHEMA: the version that a backup is from, or else the newest one, if it has images and can use that database.
version_for() {
	local one have rc
	git -C "$top" fetch --quiet --tags 2>/dev/null || true
	for one in $1 $(git -C "$top" rev-list --first-parent --max-count=5 origin/HEAD 2>/dev/null); do
		[[ $one =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || continue
		have=$(schema_of "$one")
		[[ -n $have && ! $have < $2 ]] || continue
		rc=0
		there "$one" || rc=$?
		((rc != 0)) || { echo "$one" && return; }
		((rc == 1)) || return 1
	done
	return 1
}
# An older program can't use a newer database.
schema=$(about schema)
if [[ -z ${PANOPTES_BACKUP_IMAGE:-} && -n $version && $schema =~ ^[0-9]{14}$ ]]; then
	from=$(about version)
	mine=$(schema_of "$version")
	if [[ -n $mine && $mine < $schema ]]; then
		[[ -z $(git -C "$top" status --porcelain --untracked-files=no) ]] || die "this backup is from a newer version, and there are changed files in $top. Put them away first: git stash"
		next=$(version_for "$from" "$schema") || die "this backup takes ${from:+version ${from:0:12}, or }a version with the migration $schema, and there are no images of one to download. Nothing has changed."
		say "The backup is from a newer version, so this goes to ${next:0:12}."
		source_to "$next"
		rm -rf -- "$stage" # nobody else does, once this is another one
		PANOPTES_RESTORE_KEY=$key exec "$here/restore.sh" "${arguments[@]}"
	fi
	# And it's the program of this source, as long as there's one. The settings are the backup's, which say what else runs.
	if ! env_file="$stage/.env" fit_images "$version"; then
		made=$(made_from "$program_image")
		if [[ -n $made && $made != "$version" ]]; then
			theirs=$(schema_of "$made")
			[[ -n $theirs && ! $theirs < $schema ]] || die "there are no images of this version, ${version:0:12}, and those that are here can't use the backup's database. Nothing has changed."
			say "There are no images of this version, so this goes on with those of ${made:0:12}."
		fi
	fi
fi

project=$(env_file=$stage/.env compose config | sed -n 's/^name: //p')
# What the central services keep, all of which --replace deletes. backup_test.go fails if Compose has a
# volume that's neither here nor in its list of those that stay.
volumes() {
	local name
	for name in postgres nats nats-auth opensearch uploads blobs backup-program backup-keys; do
		docker volume ls --quiet --filter "label=com.docker.compose.project=${project:?}" --filter "label=com.docker.compose.volume=$name"
	done
}
# The containers of the central services: those of our image, and those that use the volumes. The
# eye and the worker may be in the same project, and stay.
central() {
	local all
	all=$(volumes)
	docker ps --all --quiet --filter "label=com.docker.compose.project=${project:?}" |
		xargs -r docker inspect --format '{{.Id}} {{.Config.Image}} {{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' |
		awk -v volumes="$all" 'BEGIN { split(volumes, v) } $2 ~ /\/panoptes(:|@|$)/ { print $1; next } { for (i = 3; i <= NF; i++) for (j in v) if ($i == v[j]) { print $1; next } }'
}
if ! $replace && [[ -n $(volumes) ]]; then
	die "this host has data of an installation, without its settings. --replace deletes it and restores this in its place."
fi
journal=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.volume=deletions")
made=$(about made)
replay=$(cat /proc/sys/kernel/random/uuid)
[[ $made =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "Missing backup time. Check the backup before restoring."

# limits_in DIRECTORY: the files that a part "limits" has. Anything else in there is nobody's.
limits_in() { find "$1" -mindepth 1 -maxdepth 1 -type f -regextype posix-extended -regex '.*/[A-Za-z0-9_-]+\.limits' -print0; }
# newer_limits: the newest backup next to this one that has what people had excluded, turned off or left alone. If it's newer than this one, and has
# the same key, it's of this installation, or of a copy. The names of backups sort by time. Each is unpacked into a directory of its own: one that's
# cut off can leave something behind. tar has its -i for the same reason as in backup.sh.
newer_limits() {
	local one into LC_ALL=C
	while IFS= read -r one; do
		[[ $one > panoptes-$made.backup ]] || return 1
		grep -qx limits <<<"$(tar -tf "$(dirname -- "$file")/$one" 2>/dev/null)" || continue
		into=$stage/limits-$one
		mkdir -m 0700 -- "$into"
		tar -xOf "$(dirname -- "$file")/$one" limits 2>/dev/null | program "$key" unseal 2>/dev/null | tar -C "$into" -xif - 2>/dev/null || continue
		[[ -n $(limits_in "$into" | tr '\0' ' ') ]] || continue
		echo "$one" && return
	done < <(find "$(dirname -- "$file")" -maxdepth 1 -type f -regextype posix-extended -regex '.*/panoptes-[0-9]{8}T[0-9]{6}Z\.backup' -printf '%f\n' | LC_ALL=C sort -r)
	return 1
}
# Never overwrite the host's own file. For each organization, use the selected
# archive only if the newer archive has no file. Tie both sources to this replay
# so an interrupted restore can't supply another backup's decisions.
mkdir -m 0700 -- "$stage/put"
stage_limits() {
	local one
	limits_in "$1" >"$stage/limit-files"
	while IFS= read -rd '' one; do
		[[ ! -e $stage/put/${one##*/}.backup-$replay ]] || continue
		install -m 0600 -- "$one" "$stage/put/${one##*/}.$2"
	done <"$stage/limit-files"
}
if newer=$(newer_limits); then
	stage_limits "$stage/limits-$newer" "backup-$replay"
fi
stage_limits "$stage/selected" "selected-$replay"
staged=$(find "$stage/put" -type f -print -quit)

# A compatible schema says nothing about the names the migrator reads. Ask its
# image, which can differ from the one opening the backup during a rollback.
migrator=$(env_file="$stage/.env" compose config --images migrate | grep -E '/panoptes(:|@)' | head -n 1)
rc=0
format=$(program_image="$migrator" program "" migrate --restore-staging </dev/null 2>/dev/null) || rc=$?
if ((rc == 0)) && [[ $format == limits-v2 ]]; then
	# Older migrators expect just the UUID and will reject this if the image changes after the check.
	pending=$format-$replay
elif ((rc == 2)) && [[ ${PANOPTES_ROLLBACK:-} == 1 && -n $journal && -z $staged ]]; then
	# Earlier releases reject the flag. They could mistake an interrupted
	# restore's unpaired file for this one, or use partially published files
	# because they do not know how to recover an interrupted batch.
	env_file="$stage/.env" in_deletions "$journal" 'left=$(find . -maxdepth 1 \( -name "*.limits.backup" -o -name ".limits-undo" \) -print -quit) && [[ -z $left ]]' ||
		die "Cannot rule out leftover restrictions from an earlier restore. Use matching versions of restore.sh and the migrator."
	pending=$replay
else
	die "The versions of restore.sh and the migrator must agree on how to restore restrictions. Use matching images before retrying. Nothing has been replaced."
fi
unset PANOPTES_RESTORE_PENDING
if [[ -z $journal ]]; then
	if [[ -n $(volumes) ]]; then
		die "The deletions volume is missing. Recover it before replacing this installation. To restore without deletion history, use a new host."
	fi
	docker volume create --label "com.docker.compose.project=$project" --label com.docker.compose.volume=deletions "${project}_deletions" >/dev/null
	say "New installation without deletion history. Devices in this backup can return."
fi
env_file="$stage/.env" set_env PANOPTES_RESTORE_PENDING "$pending"
# Until then, the old installation can have written down what people have said since the backup. If it's gone already, nobody knows.
stopped=$(docker ps --all --quiet --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=panoptes" |
	xargs -r docker inspect --format '{{.State.Running}} {{.State.FinishedAt}}' |
	awk -v now="$(date -u +%Y-%m-%dT%H:%M:%SZ)" '{ at = $1 == "true" ? now : $2 } at > last { last = at } END { print last }')
if $replace; then
	say "removing what's here"
	central | xargs -r docker stop >/dev/null
	central | xargs -r docker rm >/dev/null
	volumes | xargs -r docker volume rm >/dev/null
	if $there; then
		old=$(mktemp -d "$dir/replaced-$(date -u +%Y%m%dT%H%M%SZ)-XXX")
		for name in .env secrets; do
			[[ ! -e $dir/$name ]] || mv -- "$dir/$name" "$old/"
		done
		say "its settings and secrets are in $old now"
	fi
fi
trap 'rc=$?; rm -rf -- "$stage"; ((rc == 0)) || say "This installation is incomplete now. When the reason is out of the way, run the same command again, with --replace."' EXIT

mv -- "$stage/.env" "$env_file"
mv -- "$stage/secrets" "$secrets"
# The paths may be others here, and the address too.
"$here/setup.sh" --dir "$dir" "${setup[@]}" >&2
# Search may have an index from another time, or none. Any new text here makes it anew.
set_env PANOPTES_SEARCH_REBUILD "restored $(about made) at $(date -u +%Y%m%dT%H%M%SZ)"

say "restoring the keys of the message bus"
compose up --no-start --no-deps --quiet-pull nats-auth
part bus | compose cp --archive - nats-auth:/var/lib/panoptes
say "restoring the database"
compose up --detach --wait --quiet-pull postgres
# The owner is there already.
part roles | sed -E '/^(CREATE|ALTER) ROLE panoptes_owner\b/d' | in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 >/dev/null
part database | in_database pg_restore -U panoptes_owner -d panoptes --single-transaction --exit-on-error
# Whoever was signed in when the backup was made isn't any more, nor on their way to a provider of single sign-on:
# somebody may have been shut out since. A backup can be from before there were these tables.
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$do\$ DECLARE t text; who text := 'u.link_issuer LIKE ''ldap:%'''; BEGIN
	FOREACH t IN ARRAY ARRAY['sign_on_trips', 'sign_on_links', 'sessions'] LOOP
		IF to_regclass('public.' || t) IS NOT NULL THEN EXECUTE format('DELETE FROM public.%I', t); END IF;
	END LOOP;
	-- A directory may still count wrong passwords from after the backup, which nobody here knows of any more. So
	-- nothing is sent to one until it was quiet for long enough.
	IF to_regclass('public.sign_on_tries') IS NOT NULL THEN
		INSERT INTO public.sign_on_tries (org_id, try_id, account, tried_at)
			SELECT org_id, 'restored-' || extract(epoch FROM clock_timestamp())::bigint, decode(repeat('00', 32), 'hex'), clock_timestamp() FROM public.organizations;
		UPDATE public.sign_on_drafts SET tested_revision = NULL, tested_at = NULL, passed = false, directory = NULL;
	END IF;
	-- Nobody knows who has left a directory since the backup, or lost the group that gives them their role. Until a directory or a
	-- sign-in says that they're still there, what they've made pauses.
	IF EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'users' AND c.column_name = 'role_by') THEN
		who := '(' || who || ' OR u.role_by = ''group'')';
	END IF;
	FOREACH t IN ARRAY ARRAY['lookup_keys', 'enrollment_tokens', 'worker_tokens'] LOOP
		IF EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = t AND c.column_name = 'paused_hash') THEN
			EXECUTE format('UPDATE public.%I k SET paused_hash = secret_hash, secret_hash = sha256((gen_random_uuid()::text || gen_random_uuid()::text)::bytea)
				FROM public.users u WHERE u.org_id = k.org_id AND u.user_id = k.created_by AND %s AND k.paused_hash IS NULL AND k.revoked_at IS NULL', t, who);
		END IF;
	END LOOP;
	IF to_regclass('public.sign_on_checks') IS NOT NULL THEN
		UPDATE public.sign_on_drafts SET proved_revision = NULL;
		DELETE FROM public.sign_on_checks;
		UPDATE public.sign_on_providers SET asked_at = NULL, waits_until = NULL WHERE kind = 'ldap';
	END IF;
	IF to_regclass('public.sign_on_provider_drafts') IS NOT NULL THEN
		UPDATE public.sign_on_provider_drafts SET tested_revision = NULL, tested_at = NULL, passed = false, proved_revision = NULL, test_id = NULL, last_test = NULL;
	END IF;
	-- Somebody has pressed for whoever has an address, and that can be over since the backup. Something else can be there now.
	IF EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'infrastructure_snmp' AND c.column_name = 'pressed_address_at') THEN
		UPDATE public.infrastructure_snmp SET pressed_address_at = NULL;
	END IF;
	-- Somebody may have turned this off since the backup, and new gear would get the community string within minutes, for anybody to read.
	-- What's read already goes on.
	IF EXISTS (SELECT 1 FROM information_schema.columns c WHERE c.table_schema = 'public' AND c.table_name = 'management_networks' AND c.column_name = 'v2c_sent_by_itself_since') THEN
		UPDATE public.management_networks SET v2c_sent_by_itself_since = NULL;
	END IF;
	IF to_regclass('public.sign_on_lower_roles') IS NOT NULL THEN
		DELETE FROM public.sign_on_lower_roles;
	END IF;
	-- A login that goes to one printer, battery backup or storage box was for whoever had its address then.
	IF EXISTS (SELECT FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'single_approvals' AND column_name = 'restored_at') THEN
		UPDATE public.single_approvals SET restored_at = now();
		UPDATE public.eyes e SET config_incomplete_since = now()
			WHERE config_incomplete_since IS NULL AND EXISTS (SELECT FROM public.single_approvals a WHERE a.org_id = e.org_id AND a.eye_id = e.eye_id);
	END IF;
END \$do\$" >/dev/null
waiting=$(in_database psql -U panoptes_owner -d panoptes -qAtXc "SELECT count(*) FROM public.single_approvals" 2>/dev/null) || waiting=0 # there may be no such table yet
# A server that reports sign-ins never sends again what it had sent after the backup. So that's a gap, from when the
# backup last heard from it. Without this note, nobody could see that something is missing.
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$do\$ BEGIN
	IF to_regclass('public.signin_gaps') IS NOT NULL THEN
		INSERT INTO public.signin_gaps (org_id, server_id, since, until_at)
			SELECT org_id, server_id, coalesce(heard, created_at), clock_timestamp() FROM public.signin_servers WHERE key_hash IS NOT NULL ON CONFLICT DO NOTHING;
	END IF;
END \$do\$" >/dev/null || say "couldn't note that network sign-ins from after the backup are missing. Everything else goes on."
in_database psql -U panoptes_owner -d panoptes -qXc 'ANALYZE'
# The backup can be from before somebody turned this off, or tagged what has to stay. What goes by itself is gone for good, and the
# first run would be within minutes. A backup from an older version doesn't have the table yet.
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF to_regclass('public.deletion_settings') IS NOT NULL THEN UPDATE deletion_settings SET by_age = false; END IF; END \$\$"

# The backup can also be from before somebody made a management network smaller, took a login out of it, or said to leave something
# alone. So no login goes anywhere new by itself for an hour, and in networks that wait for a press, until somebody has pressed again.
# What's read already goes on. If the volume "deletions" has all that people have said since, the replay below brings that back.
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF to_regclass('public.gear_tries') IS NOT NULL THEN UPDATE gear_tries SET state = 'dropped', ended_at = statement_timestamp(), put_away = false, why = 'the database was restored from a backup' WHERE state = 'trying'; UPDATE management_networks SET reads_since = NULL, widened_at = statement_timestamp() WHERE reads_since IS NOT NULL; END IF; END \$\$"

if [[ -n $staged ]]; then
	compose up --no-start --no-deps --quiet-pull migrate
	# With the directory itself: nobody else may look into the volume, also if it's new.
	tar -C "$stage/put" --owner 65532 --group 65532 --numeric-owner -cf - . | compose cp --archive - migrate:/var/lib/panoptes/deletions
fi

# Only Postgres is running. No listeners, workers or search rebuild until
# migrations, the restore marker and deletion replay have all succeeded.
say "updating the database and replaying deletions"
compose run --rm --no-deps -T -e "PANOPTES_RESTORE_PENDING=$pending" -e "PANOPTES_RESTORE_FROM=$made" -e "PANOPTES_REPLAY_ID=$replay" -e "PANOPTES_RESTORE_STOPPED=$stopped" migrate 2>&1 | tee "$stage/replay" >&2 ||
	die "Restore stopped before startup. Check the database and deletion journal, then repeat restore.sh with --replace. Do not start services by hand."

# Only an explicit rollback may use the older schema. Its timer replays
# from the original two-column journal once the old services start.
if [[ ${PANOPTES_ROLLBACK:-} == 1 && $(in_database psql -U panoptes_owner -d panoptes -qXAt -v ON_ERROR_STOP=1 -c "SELECT EXISTS (SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='restores' AND column_name='replay_id')") == f ]]; then
	in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "INSERT INTO restores (org_id,restored_at,backup_from) SELECT org_id,statement_timestamp(),to_timestamp('$made','YYYYMMDD\"T\"HH24MISS\"Z\"') FROM organizations"
	say "This older release replays deletions within minutes of startup. Devices can be visible. Don't edit devices until then."
else
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF EXISTS (SELECT FROM organizations o WHERE NOT EXISTS (SELECT FROM restores r WHERE r.org_id=o.org_id AND r.replay_id='$replay' AND r.replayed_at IS NOT NULL)) THEN RAISE EXCEPTION 'missing completed restore'; END IF; END \$\$" ||
	die "No completed replay for this restore. Check the image and journal, then repeat restore.sh with --replace."

fi
set_env PANOPTES_RESTORE_PENDING ""

# The worker, its browser and an eye come last, and nothing waits for them: they have keys and needs of their own,
# which this host may not have. The central services do without them.
rest=$(get_env COMPOSE_PROFILES | tr ',' '\n' | grep -vx search | paste -sd, -) || true
search=$(get_env COMPOSE_PROFILES | tr ',' '\n' | grep -x search | head -n 1) || true
without_keys=()
for name in worker eye; do
	[[ ,$rest, != *,$name,* || -n $(docker volume ls --quiet --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.volume=$name") ]] || without_keys+=("$name")
done
say "starting everything"
COMPOSE_PROFILES=$search compose up --detach --wait
say "restored, as it was at $(about made). The web UI is at $(get_env PANOPTES_PUBLIC_URL | grep . || echo "https://$(get_env PANOPTES_MGMT_HOST):$(get_env PANOPTES_UI_PORT | grep . || echo 8443)")."
[[ ! $waiting =~ ^[1-9][0-9]*$ ]] || say "$waiting printers, battery backups or storage boxes aren't read over SNMP for now, because other devices can have their addresses since the backup. Each one's page says how it goes on. To go on with all that take one login, enter that login again under Settings, SNMP logins."
say "Old devices stay until that's turned on again: Settings > Old devices."
[[ $(get_env COMPOSE_PROFILES) != *search* ]] || say "The search fills up again within minutes."
runs=$(made_from "$program_image")
if [[ -n $rest && -z ${PANOPTES_BACKUP_IMAGE:-} && -n $runs ]]; then
	# Docker would get the newest of what's missing, or start what's from another version.
	left=$(unfit "$runs" | sed 's|.*/||; s|:.*||' | paste -sd ' ' -)
	[[ -z $left ]] || say "not started, because there are no images of this version: $left"
	[[ -z $left ]] || rest=""
fi
if [[ -n $rest ]]; then
	compose up --detach --quiet-pull || say "Not all of the rest has started ($rest), and the lines above say why. The central services don't need it. To try again:

  docker compose -f $here/compose.yaml up --detach

  If it's the AppArmor profile: sudo ./install.sh in the directory eye-host loads it."
	for name in "${without_keys[@]}"; do
		say "The $name needs new keys: Settings > ${name^}s > Give it new keys."
	done
fi
# Once more, because by now nobody sees any more what the replay has said.
! grep -q "stricter in a newer backup counts" "$stage/replay" || say "What's excluded or turned off in ${newer:-a newer backup} is so here, too."
! grep -q "was damaged" "$stage/replay" || say "What people had excluded or turned off since the backup is lost, because the file with that was damaged. Look under Settings whether something is missing."
say "Check access and recipients against your records of changes since the backup."
say "  Settings > People — check roles and disable accounts that should no longer have access."
say "  API > Keys — revoke any keys that should no longer work."
say "  Monitor > Channels — verify each destination and turn off obsolete channels."
