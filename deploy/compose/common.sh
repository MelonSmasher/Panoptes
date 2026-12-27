# shellcheck shell=bash
# What setup.sh, backup.sh, restore.sh and upgrade.sh share. They source it, and it does nothing by
# itself. Each sets `dir`, where .env and secrets/ are, and all but setup.sh then call use_dir.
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
	# Running setup.sh again leaves the file as somebody has it.
	if grep -q "^$1=" "$env_file" 2>/dev/null && [[ $(get_env "$1") == "$2" ]]; then return 0; fi
	tmp=$(mktemp "$env_file.XXXXXX")
	[[ ! -f $env_file ]] || grep -v "^$1=" "$env_file" >"$tmp" || true
	printf "%s='%s'\n" "$1" "$2" >>"$tmp"
	chmod 0644 "$tmp"
	mv -- "$tmp" "$env_file"
}

# runs_now: the version that's running, if its image says which it is.
runs_now() { docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$(compose ps --quiet panoptes)" 2>/dev/null; }

# has_profile NAME: whether an optional part is on.
has_profile() { [[ ,$(get_env COMPOSE_PROFILES), == *,$1,* ]]; }

# profile on|off NAME: turns an optional part on or off.
profile() {
	local all
	all=$(get_env COMPOSE_PROFILES)
	all=,${all:+$all,}
	if [[ $1 == on ]]; then
		! has_profile "$2" || return 0
		all+=$2,
	else
		has_profile "$2" || return 0
		all=${all//,$2,/,}
	fi
	all=${all#,}
	set_env COMPOSE_PROFILES "${all%,}"
}

# build_decoder: builds the image that decodes the video of cameras. It isn't in the registry. Without a cache, it gets ffmpeg's newest mends.
build_decoder() { docker build --pull --no-cache --file "$here/../images/decoder/Dockerfile" --tag panoptes-decoder "$here/../.."; }

# image: the image of the central services, which can also seal backups and open them. Compose needs settings to say which it is. Until
# there are some, these do.
image() {
	(
		[[ -f $env_file ]] || export env_file=/dev/null PANOPTES_MGMT_ADDR=127.0.0.1 PANOPTES_MGMT_HOST=127.0.0.1 PANOPTES_SECRETS_DIR=/nonexistent
		compose config --images panoptes
	) | grep -E '/panoptes(:|@)' | head -n 1
}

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

# made_from NAME: the version that an image here says it was made from. Nothing if there's none, or if it doesn't say.
made_from() { docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$1" 2>/dev/null || true; }

# ours: the images of Panoptes that containers of this installation were made from, each as its
# ID and its name.
ours() {
	compose ps --all --quiet | xargs -r docker inspect --format '{{.Image}} {{.Config.Image}}' |
		awk '$2 ~ /\/panoptes(-[a-z]+)?:[^\/@]+$/' | sort -u
}

# names: the images of Panoptes that this installation takes, with the version that's checked out.
names() {
	{
		ours | awk '{ print $2 }'
		compose config --images 2>/dev/null || true # something new in .env may still be missing
	} | grep -E '/panoptes(-[a-z]+)?:[^/@]+$' | LC_ALL=C sort -u
}

# download VERSION: gets its images from the registry, and gives them the names that they have here. That's all of them, each
# saying that it was made from this version, or none.
download() {
	local name tag i there=() mine=()
	# A release has its number there, and any other version its commit.
	for tag in $(git -C "$top" tag --points-at "$1" --list 'v*' | sed 's/^v//') "sha-${1:0:12}"; do
		there=() mine=()
		while read -r name; do
			there+=("${name%:*}:$tag") mine+=("$name")
			pulled "${name%:*}:$tag" "$1" || {
				# None of those that are there already is of any use without the others.
				for i in "${there[@]}"; do drop "$i"; done
				continue 2
			}
		done < <(names)
		((${#there[@]} > 0)) || return 1
		for i in "${!there[@]}"; do
			[[ ${there[i]} != "${mine[i]}" ]] || continue
			docker tag "${there[i]}" "${mine[i]}" || return 1
			drop "${there[i]}"
		done
		return 0
	done
	return 1
}

# there VERSION: whether the registry has that version's images, going by the one of the central services. 124 is that it didn't answer
# in time, and then it isn't asked again. In the foreground, Ctrl-C gets to it and to the script.
silent=""
there() {
	local name rc=0
	[[ -z $silent ]] || return 124
	name=$(image 2>/dev/null) || return 1
	# Docker doesn't always end when it's asked to, and 137 is that it had to be made to.
	timeout --foreground --kill-after 1 20 docker manifest inspect "${name%:*}:sha-${1:0:12}" >/dev/null 2>&1 || rc=$?
	((rc != 137)) || rc=124
	((rc != 124)) || silent=1
	return "$rc"
}

# source_to VERSION: checks it out. Containers read some of the files, so others may too.
source_to() { (umask 022 && git -C "$top" -c advice.detachedHead=false checkout --quiet --detach "$1"); }

# schema_of VERSION: the newest migration that a version of the source has. Nothing if that's not known here.
schema_of() {
	git -C "$top" ls-tree --name-only "$1" internal/db/migrations/ 2>/dev/null | sed -n 's|.*/\([0-9]\{14\}\)_[^/]*\.sql$|\1|p' | sort | tail -n 1 || true
}

# unfit VERSION: which of the images that this installation takes aren't here, or say that they were made from another version. One that
# somebody has built by hand doesn't say.
unfit() {
	local name made
	while read -r name; do
		made=$(made_from "$name")
		{ [[ -z $made || $made == "$1" ]] && docker image inspect "$name" >/dev/null 2>&1; } || echo "$name"
	done < <(names)
}

# fit_images VERSION: has the images be those of the source that's checked out, which is that version. Docker takes whatever has the
# same name, and only looks for one that it doesn't have.
fit_images() {
	[[ -n $(unfit "$1") ]] || return 0
	there "$1" || return 1
	say "downloading the images"
	download "$1"
}

# settle ARGUMENT...: before there's an installation, it goes to the newest version that the registry has the images of, and starts the
# script over there with its arguments. Images come some minutes after the source, and until then, Docker would get older ones than the
# source without a word. Only a clone that nobody has touched moves: any other is somebody's own.
settle() {
	local version one rc=0
	top=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null) && version=$(git -C "$top" rev-parse HEAD 2>/dev/null) || return 0
	[[ $version == "$(git -C "$top" rev-parse --verify --quiet origin/HEAD)" && -z $(git -C "$top" status --porcelain --untracked-files=no) ]] || return 0
	there "$version" || rc=$?
	((rc == 1)) || return 0
	for one in $(git -C "$top" rev-list --first-parent --max-count=5 "$version^" 2>/dev/null); do
		there "$one" || continue
		say "The images of the newest version aren't there yet, so this takes the one before."
		source_to "$one"
		exec "$here/$(basename -- "$0")" "$@"
	done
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

# in_deletions VOLUME SCRIPT runs a fixed command with read-only access to the journal.
in_deletions() {
	docker run --rm --log-driver none --network none --memory 64m --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532 \
		--volume "$1:/deletions:ro" --entrypoint bash "$(compose config --images postgres | grep postgres | head -n 1)" \
		-c "set -o pipefail; cd /deletions && $2"
}

# limits: what people have excluded, turned off or left alone, as a tar of files. Only the user of the central services may read it. What's next to it,
# which devices they've deleted, isn't for a backup: whoever restores that on a new host can have such a device again.
limits() {
	local volume
	volume=$(docker volume ls --quiet --filter "label=com.docker.compose.project=$(compose config | sed -n 's/^name: //p')" --filter "label=com.docker.compose.volume=deletions")
	# Nobody makes that volume here: restore.sh goes by whether it's there.
	[[ -n $volume ]] || { tar -cf - -T /dev/null && return; }
	in_deletions "$volume" "find . -maxdepth 1 -type f -name '*.limits' -print0 | tar --null --numeric-owner -T - -cf -"
}

# in_database COMMAND...: runs one of Postgres's own tools next to the database, as its owner.
in_database() { compose exec --no-TTY postgres "$@"; }

# The service "backup" has the same tools without Docker.
[[ -z ${PANOPTES_INSIDE:-} ]] || . "$here/inside.sh"
