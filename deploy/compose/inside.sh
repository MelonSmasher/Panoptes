# shellcheck shell=bash disable=SC2154
# What's different for backup.sh in the service "backup": Postgres's tools and Panoptes' own program are at hand, and there's no Docker.
# common.sh sources it there. These take the place of its functions of the same names. PANOPTES_INSIDE is where they find the rest.
# Whoever has installed Panoptes has no name in here, and Postgres's tools don't start without one.
export PGHOST=postgres PGUSER=panoptes_owner PGDATABASE=panoptes
need_docker() { :; }
image() { :; }

compose() {
	case $* in
	"ps --status running --quiet postgres") pg_isready -q && echo postgres ;;
	"ps --all --quiet nats-auth") find "$PANOPTES_INSIDE/keys" -name bus ;;
	# The service "backup-keys" is at the other end of this pipe.
	"cp nats-auth:/var/lib/panoptes/. -") timeout 60 cat "$PANOPTES_INSIDE/keys/bus" ;;
	*) die "nothing in here does: docker compose $*" ;;
	esac
}

program() {
	local key=$1
	shift
	PANOPTES_BACKUP_KEY=$key "$PANOPTES_INSIDE/program/app" "$@"
}

# The same service is at the other end of this one.
limits() { timeout 60 cat "$PANOPTES_INSIDE/keys/limits"; }

runs_now() { "$PANOPTES_INSIDE/program/app" version; }

in_database() { PGPASSWORD=$(<"$secrets/postgres_owner_password") "$@"; }
