#!/usr/bin/env bash
# Writes a backup of a running installation into one encrypted file: the database, the settings,
# the secrets, the keys of the message bus, and what people have excluded. restore.sh brings it back, on this host or on a
# new one. Nothing has to stop for it.
#
# Not in it: the search index, which is rebuilt from the database, and what's on its way through
# the message bus at that moment. An eye's own keys are on the eye's host.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

usage() {
	cat <<'EOT'
usage: backup.sh [--to <directory>] [--keep <number>] [--dir <directory>]
       backup.sh --show-key

  --to        Where to put the file. Default: where the nightly backups go (setup.sh --backups).
  --keep      Delete all but this many of the newest backups in that directory. The one from
              before the last upgrade stays.
  --show-key  Show the key that opens this installation's backups.
  --dir       Where .env and secrets/ are. Default: next to this script.

setup.sh turns on a backup every night. This makes one now.
Without the key, nobody can open the backups. Keep it somewhere other than on this host.
EOT
}

to="" keep="" show=false
while (($#)); do
	case $1 in
	--to | --keep | --dir)
		[[ -n ${2:-} ]] || die "$1 needs a value"
		case $1 in
		--to) to=$2 ;;
		--keep) keep=$2 ;;
		--dir) dir=$2 ;;
		esac
		shift 2
		;;
	--show-key) show=true && shift ;;
	-h | --help) usage && exit 0 ;;
	*) usage >&2 && exit 2 ;;
	esac
done
[[ -z $keep || $keep =~ ^[1-9][0-9]*$ ]] || die "--keep needs a number, 1 or more"
use_dir
key_file=$secrets/backup_key
# have_key: makes the key if there's none yet.
have_key() {
	[[ ! -s $key_file ]] || return 0
	program_image=$(image)
	program "" backup-key >"$secrets/.backup_key"
	chmod 0400 "$secrets/.backup_key"

	mv -- "$secrets/.backup_key" "$key_file"
	made_key=true
}
made_key=false
if $show; then
	if [[ ! -s $key_file ]]; then
		[[ -f $env_file && -d $secrets ]] || die "there's no installation in $dir"
		need_docker
		have_key
	fi
	cat -- "$key_file"
	exit 0
fi
[[ -f $env_file && -d $secrets ]] || die "there's no installation in $dir"
need_docker
[[ -n $(compose ps --status running --quiet postgres) ]] || die "the database isn't running. Start the installation first."
[[ -n $(compose ps --all --quiet nats-auth) ]] || die "the service nats-auth isn't there, and its keys belong in the backup. Start the installation first."

to=${to:-$(get_env PANOPTES_BACKUP_DIR)}
to=$(realpath -m -- "${to:-$dir/backups}")
# Where backups have gone that were on a disk of their own, or on another machine. If one of these
# isn't mounted, its directory is on this host's disk. The backups would go there, fill it, and be lost with it.
mounted=$dir/.backup-mounts
own_disk() { # whether that's the disk that the system or this installation is on
	local there=$to
	while [[ ! -e $there ]]; do there=$(dirname -- "$there"); done
	there=$(stat -c %d -- "$there")
	[[ $there == "$(stat -c %d /)" || $there == "$(stat -c %d -- "$dir")" ]]
}
if own_disk && grep -qxF -- "$to" "$mounted" 2>/dev/null; then
	die "$to isn't mounted: earlier backups went to another disk there, and now it's on this host's own.
Mount it. If it's meant to be like this, delete the line from $mounted."
fi
mkdir -p -- "$to"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
stage=$(mktemp -d "$to/.unfinished.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

program_image=$(image)
have_key
if $made_key && [[ -z ${PANOPTES_INSIDE:-} ]]; then
	say "This is the key to your backups. Write it down, and keep it somewhere other than on this host:"
	say ""
	say "  $(<"$key_file")"
	say ""
fi
key=$(<"$key_file")

# part NAME: encrypts what comes in. Nothing is written to the disk unencrypted.
part() { program "$key" seal >"$stage/$1"; }

say "backing up the settings, secrets and keys"
schema=$(in_database psql -U panoptes_owner -d panoptes -Atqc 'SELECT max(version_id) FROM goose_db_version WHERE is_applied')
# The version that's running, which a restore can go to if it's an older one.
version=$(runs_now) || version=""
cat >"$stage/about" <<EOT
format=1
made=$stamp
schema=$schema
version=$version
EOT
tar -C "$stage" -cf - about -C "$dir" --exclude='secrets/.*' .env secrets | part settings
compose cp nats-auth:/var/lib/panoptes/. - | part bus
limits | part limits
say "backing up the database"
in_database pg_dumpall -U panoptes_owner --roles-only --no-role-passwords | part roles
# What names were tried in the last two hours is nobody's business later, and says nothing without the program that has counted them.
in_database pg_dump -U panoptes_owner -d panoptes --format=custom --exclude-table-data=public.signin_tries | part database

# A backup that can't be opened is worse than none.
say "checking it"
for name in settings bus limits roles database; do
	program "$key" unseal <"$stage/$name" >/dev/null || die "the part $name can't be read back"
done
# Whoever reads these can have failed without a word, as in the service "backup-keys". A tar ends in two empty blocks. Without them, somebody has
# stopped in the middle, or never begun. With -i, tar reads to the end, however much comes after them. It would only wait for the rest of its 10 KiB.
{ program "$key" unseal <"$stage/limits" | tar -tif - >/dev/null 2>&1 && program "$key" unseal <"$stage/limits" | tail -c 1024 | cmp -s - <(head -c 1024 /dev/zero); } ||
	die "what people have excluded or turned off can't be read. Look at the volume deletions."
cat >"$stage/README" <<EOT
This is a backup of Panoptes, made at $stamp. deploy/compose/restore.sh restores it, and asks for
the key. Each part is encrypted with age (https://age-encryption.org).
EOT
file=$to/panoptes-$stamp.backup
tar -C "$stage" -cf "$stage/whole" README settings bus limits roles database
mv -- "$stage/whole" "$file"

if [[ -n $keep ]]; then
	# The names sort by time. The way back from the last upgrade can take its backup, however many nights ago that was.
	way_back=$(sed -n 's/^backup=//p' "$dir/.previous" 2>/dev/null) || true
	find "$to" -maxdepth 1 -type f -name 'panoptes-*Z.backup' -print0 | sort -zr | tail -zn "+$((keep + 1))" |
		{ grep -zvxF -- "${way_back:-/}" || true; } | xargs -0r rm -f --
fi
# In the service "backup", nobody can tell which disk the system is on.
[[ -n ${PANOPTES_INSIDE:-} ]] || own_disk || grep -qxF -- "$to" "$mounted" 2>/dev/null || echo "$to" >>"$mounted"
# upgrade.sh runs this before the database has the table.
in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "DO \$\$ BEGIN IF to_regclass('public.backups') IS NOT NULL THEN
	INSERT INTO backups (org_id, made_at) SELECT org_id, now() FROM organizations;
	DELETE FROM backups WHERE made_at < now() - interval '1 year';
END IF; END \$\$" >/dev/null || say "couldn't note down that there's a backup, so the doctor may say that there's none"
say "done: $(du -h -- "$file" | cut -f1) in"
echo "$file"
