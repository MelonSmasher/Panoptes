# shellcheck shell=bash
# What backup.sh, restore.sh and upgrade.sh share. They source it, and it does nothing by
# itself. Each sets `dir`, where .env and secrets/ are, and then calls use_dir.
#
# COMPOSE_FILE and COMPOSE_PROJECT_NAME work as they do for Docker Compose, for an installation
# that adds files of its own or has another name. Without them it's compose.yaml, next to this.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
export COMPOSE_FILE=${COMPOSE_FILE:-$here/compose.yaml}
dir=$here

die() {
	echo "$(basename -- "$0"): $*" >&2
	exit 1
}
say() { printf '%s\n' "$*" >&2; }

# use_dir: settles where the settings and secrets are, and that nothing else is at work on them.
use_dir() {
	mkdir -p -- "$dir"
	dir=$(cd -- "$dir" && pwd)
	env_file=$dir/.env secrets=$dir/secrets
	# upgrade.sh runs backup.sh while it holds the lock itself.
	if [[ ${PANOPTES_LOCKED:-} != "$dir" ]]; then
		exec {lock}<"$dir"
		flock -n "$lock" || die "another backup, restore or upgrade is running"
		export PANOPTES_LOCKED=$dir
	fi
}

# need_docker: says so if this user can't use Docker. Otherwise it would look as if nothing were running.
need_docker() {
	local said
	command -v docker >/dev/null || die "docker isn't installed"
	said=$(docker version --format '{{.Server.Version}}' 2>&1) || die "can't use Docker: $(tail -n 1 <<<"$said")
docs/install.md, \"What you need\", says how to allow it to a user."
}

compose() { docker compose --env-file "$env_file" "$@"; }

# get_env KEY: what .env has for it, if anything.
get_env() {
	[[ -f $env_file ]] || return 0
	sed -n "s/^$1='\{0,1\}\([^']*\)'\{0,1\}\$/\1/p" "$env_file" | tail -n 1
}

# set_env KEY VALUE: changes that line of .env, and leaves the others alone.
set_env() {
	local tmp
	tmp=$(mktemp "$env_file.XXXXXX")
	grep -v "^$1=" "$env_file" >"$tmp" || true
	printf "%s='%s'\n" "$1" "$2" >>"$tmp"
	chmod 0644 "$tmp"
	mv -- "$tmp" "$env_file"
}

# image: the image of the central services, which can also seal backups and open them.
image() { compose config --images panoptes | grep -E '/panoptes(:|@)' | head -n 1; }

# drop NAME: takes that name away from an image, if there is one.
drop() { docker rmi "$1" >/dev/null 2>&1 || true; }

# pulled NAME VERSION: downloads an image, if the registry has it and it says itself that it was made from that version.
pulled() {
	docker pull --quiet "$1" </dev/null >/dev/null 2>&1 || return 1
	[[ $(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1") == "$2" ]] || {
		say "$1 isn't from this version, whatever its name says."
		return 1
	}
}

# program KEY COMMAND...: runs that image for one of its commands that needs nothing but its
# input. KEY is a backup key, and stays out of the arguments, which others on the host can see. What the
# command says, such as a new key, or a backup that's opened, is only for whoever asked. Without a log driver
# of its own, Docker would also hand it to the host's, and that can be a log server.
program() {
	local key=$1
	shift
	PANOPTES_BACKUP_KEY=$key docker run --rm --interactive --log-driver none --network none --memory 256m --read-only --cap-drop ALL \
		--security-opt no-new-privileges --env PANOPTES_BACKUP_KEY "$program_image" "$@"
}

# in_database COMMAND...: runs one of Postgres's own tools next to the database, as its owner.
in_database() { compose exec --no-TTY postgres "$@"; }
