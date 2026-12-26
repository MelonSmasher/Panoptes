#!/usr/bin/env bash
# Brings an installation to another version: it gets the source and its images, makes a
# backup, and starts the new version, which brings the database up to date first. The old version
# runs until everything is ready, so Panoptes is away for less than a minute. Eyes keep what they
# find meanwhile, and send it afterwards.
#
# The central services go first, and then eyes and workers, one at a time and in no hurry: those
# of the version before still work. The other way round, the central services may get messages
# that they don't understand.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

usage() {
	cat <<'EOT'
usage: upgrade.sh [<version>] [--build] [--to <directory>] [--no-backup] [--from <version>]
                  [--dir <directory>]
       upgrade.sh --back [--restore] [--build] [--index-deleted] [--dir <directory>]

  <version>    A tag, a branch or a commit. Default: the newest of the branch that's checked out,
               or of the main one if there's none. If its images aren't there yet, the one before.
  --build      Build the images here. Without this, they're downloaded if the registry has them for this
               very version, and only built if it doesn't.
  --back       Return to the version before the last upgrade. The data stays as it is.
  --restore    With --back: put back the data from the backup before the upgrade, too. What has
               been found since then is lost. Some versions can only be returned to like this, and
               upgrade.sh says so beforehand.
  --index-deleted
               With --back, for an OpenSearch of your own: you have deleted Panoptes' indices there.
               The one that comes with Panoptes is deleted and built anew by itself.
  --to         Where the backup goes. See backup.sh.
  --no-backup  Don't make one.
  --from       The version that's running, if the source here isn't that one's any more.
  --dir        Where .env and secrets/ are. Default: next to this script.
EOT
}

# ours: the images of Panoptes that containers of this installation were made from, each as its
# ID and its name.
ours() {
	compose ps --all --quiet | xargs -r docker inspect --format '{{.Image}} {{.Config.Image}}' |
		awk '$2 ~ /\/panoptes(-[a-z]+)?:[^\/@]+$/' | sort -u
}

# hold: gives each of these images another name, NAME-running. Where Docker keeps its images in containerd, as
# new installations of Docker 29 do, an image is gone once its last name belongs to a newer one, even if
# containers use it. It fails if that has happened to one already.
hold() {
	local id name all=true
	while read -r id name; do
		docker tag "$id" "$name-running" 2>/dev/null || { all=false && drop "$name-running"; }
	done < <(ours)
	$all
}

# let_go: takes away the names that hold gave.
let_go() {
	local name
	while read -r _ name; do drop "$name-running"; done < <(ours)
}

# source_to VERSION: checks it out. Containers read some of the files, so others may too.
source_to() { (umask 022 && git -C "$top" -c advice.detachedHead=false checkout --quiet --detach "$1"); }

# format_of VERSION: what the data of that version looks like. See data-format.
format_of() {
	local n
	n=$(git -C "$top" show "$1:deploy/compose/data-format" 2>/dev/null | grep -m 1 -xE '[0-9]+') || n=1
	echo "$n"
}

# give_up: undoes what upgrade did before it started anything.
give_up() {
	local name
	# Some of the images may be there already, and their names are the new ones' then.
	while read -r _ name; do docker tag "$name-running" "$name" 2>/dev/null || true; done < <(ours)
	let_go
	[[ $from == unknown ]] || source_to "$from"
	say "Nothing has changed: the version that was running still is."
}

# build VERSION: builds the images of the source that's checked out, which is that version.
build() {
	local name
	(
		cd "$top"
		for name in PANOPTES_REGISTRY PANOPTES_VERSION; do
			[[ -n ${!name:-} || -z $(get_env "$name") ]] || export "$name=$(get_env "$name")"
		done
		# The nearest tag, for the programs to say which version they are.
		PANOPTES_RELEASE=$(git describe --tags --always "$1") REVISION=$1 docker buildx bake -f deploy/images/docker-bake.hcl
	)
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

# there VERSION: whether the registry has that version's images, going by the one of the central services.
there() {
	local name
	name=$(names | grep -m 1 '/panoptes:') && docker manifest inspect "${name%:*}:sha-${1:0:12}" >/dev/null 2>&1
}

# with_images: the newest version up to $version that the registry has the images of. Those come some minutes after the source. Where
# it doesn't have the images of what's running either, they're built here, and it's $version itself.
with_images() {
	local one
	if [[ -z $from || $version == "$from" ]] || there "$version" || ! there "$from"; then
		echo "$version"
		return
	fi
	for one in $(git -C "$top" rev-list --first-parent --max-count=10 "$from..$version^"); do
		! there "$one" || { echo "$one" && return; }
	done
	return 1
}

# get_images VERSION: downloads the images of the source that's checked out, which is that version, or builds them.
get_images() {
	if ! $building; then
		say "downloading the images"
		! download "$1" || return 0
		say "The registry doesn't have all images of this version. If it's only minutes old, they may still be on their way."
	fi
	docker buildx version >/dev/null 2>&1 || {
		say "Building them here takes the plugin docker buildx, which isn't installed."
		return 1
	}
	say "building the images, which can take a few minutes"
	build "$1"
}

# running: the version that's running, if there's a way to tell.
running() {
	local container version made
	container=$(compose ps --quiet panoptes)
	version=$(docker inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$container")
	if [[ -z $version ]]; then
		# Images that somebody has built by hand don't say. But Git knows what was checked out then. If the image
		# is gone, it's as old as the container at least.
		made=$(docker image inspect --format '{{.Created}}' "$(docker inspect --format '{{.Image}}' "$container")" 2>/dev/null) ||
			made=$(docker inspect --format '{{.Created}}' "$container")
		version=$(git -C "$top" rev-parse --verify --quiet "HEAD@{$(date -ud "$made" '+%F %T +0000')}" 2>/dev/null) || version=""
	fi
	echo "$version"
}

# newer VERSION: whether it has all that `from` has.
newer() { git -C "$top" merge-base --is-ancestor "$from" "$1" 2>/dev/null; }

# forgets VERSION: whether that version's upgrade.sh deletes the search index by itself before anything older starts.
forgets() { git -C "$top" show "$1:deploy/compose/upgrade.sh" 2>/dev/null | grep '^forget_the_search()' >/dev/null; }

# way_back NAME: from or backup of what --back returns to.
way_back() { sed -n "s/^$1=//p" "$dir/.previous" 2>/dev/null || true; }

# came_up: whether the version that's running has ever been healthy.
came_up() {
	grep -qx up "$dir/.previous" || [[ $(compose ps --quiet panoptes | xargs docker inspect --format '{{.State.Health.Status}}') == healthy ]]
}

start() {
	compose up --detach --wait || die "not everything is healthy. This says why:

  docker compose -f $here/compose.yaml logs <service>
${1:-}"
}

# guarded: whether nats-auth has looked for floods since it and NATS started. It notes that down for each
# organization, so before Panoptes is set up there's nothing to see.
guarded() {
	local started
	started=$(compose ps --quiet nats nats-auth | xargs -r docker inspect --format "'{{.State.StartedAt}}'" | paste -sd ,)
	[[ $(in_database psql -U panoptes_owner -d panoptes -tAX -c "SELECT NOT EXISTS (SELECT FROM organizations)
		OR EXISTS (SELECT FROM bus_guard WHERE looked_at > greatest(${started:-NULL}::timestamptz))" </dev/null 2>/dev/null) == t ]]
}

# see_guarded: says so if nobody looks for floods 3 minutes after the start. Everything else works without that,
# so nobody would notice.
see_guarded() {
	local tries
	for ((tries = 0; tries < 36; tries++)); do
		! guarded || return 0
		((tries)) || say "waiting for nats-auth to look after the message bus, for 3 minutes at most"
		sleep 5
	done
	say "
ATTENTION: nobody looks after the message bus. Everything else works, but a stolen eye could stop it with a
flood, and NATS doesn't hear of keys that are revoked. This says why:

  docker compose -f $here/compose.yaml logs nats-auth
"
}

# start_comparing_anew: the new version may have compared the devices with vulnerabilities by newer rules than the
# one from before has. That one leaves such devices alone, because it takes this for an upgrade, in which both are
# there. So once the new one has stopped, nobody has compared them by any rules. It may also not know that a device can have
# vulnerabilities in what it runs itself, and would never look at those again.
start_comparing_anew() {
	local anew="UPDATE vuln_rules SET rules = 0; DELETE FROM vuln_device_matches WHERE kind = 'system'"
	compose stop vulndata && in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "$anew" </dev/null >/dev/null ||
		say "The version from before may not look for vulnerabilities, because the new one has. Once everything runs, this has it start again:

  docker compose -f $here/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c \"$anew\""
}

# The older version only knows the choices of each network. Stop writers before translating deletions.
leave_deleted_gear() {
	local sql="DO \$\$ BEGIN IF to_regprocedure('public.leave_deleted_gear()') IS NOT NULL THEN PERFORM public.leave_deleted_gear(); END IF; END \$\$"
	compose stop panoptes && in_database psql -U panoptes_owner -d panoptes -qX -v ON_ERROR_STOP=1 -c "$sql" </dev/null >/dev/null ||
		die "the version from before might read deleted gear. Check that Postgres is running and try again. Nothing older has been started."
}

# own_index: where the search index is, if it isn't the one that comes with Panoptes.
own_index() { get_env PANOPTES_OPENSEARCH_URL | grep -vxF http://opensearch:9200 || true; }

# forget_the_search: a version from before could show everybody all that the search index has of a device, and what's new in there may only
# be for administrators, such as who signs in on it. So Panoptes stops, and the index goes. Whichever version comes next builds it anew.
forget_the_search() {
	local project volume
	project=$(compose config | sed -n 's/^name: //p')
	volume=$(docker volume ls --quiet --filter "label=com.docker.compose.project=${project:?}" --filter "label=com.docker.compose.volume=opensearch")
	[[ -n $volume ]] || return 0
	compose stop panoptes && compose rm --stop --force opensearch && docker volume rm "$volume" >/dev/null || die "the search index can't be deleted, and the older version could show everybody what's in there about people. So nothing older has been started. Try this again, or start what was running:

  docker compose -f $here/compose.yaml up --detach --wait"
	say "The search is away until its index is built anew, which can take some minutes."
}

# Bash reads a script as it runs it, and the source changes on the way. So everything is in
# functions, which it has read by then.
upgrade() {
	local revision name made wanted newest before returning=--back keep=false
	[[ -f $env_file && -n $(compose ps --status running --quiet panoptes) ]] || die "there's no installation running from $dir"
	if [[ -z $continue ]]; then
		[[ -z $(git -C "$top" status --porcelain --untracked-files=no) ]] || die "there are changed files in $top. Put them away first: git stash"
		say "getting the source"
		git -C "$top" fetch --quiet --tags || die "can't get the source"
		# After an upgrade no branch is checked out, and then it's the main one.
		wanted=${version:-$(git -C "$top" rev-parse --verify --quiet '@{upstream}' || echo HEAD)}
		version=$(git -C "$top" rev-parse --verify --quiet "origin/$wanted^{commit}" || git -C "$top" rev-parse --verify --quiet "$wanted^{commit}") || die "there's no version called $wanted"
		git -C "$top" cat-file -e "$version:deploy/compose/upgrade.sh" 2>/dev/null || die "that version is older than upgrade.sh. To go back to it, use upgrade.sh --back or a backup."
		if [[ -z $from ]]; then
			from=$(running)
			[[ -n $from ]] || say "There's no telling which version is running now, so --back can't return to it afterwards. If you know which it is, stop this, and add --from <version>."
		else
			from=$(git -C "$top" rev-parse --verify --quiet "$from^{commit}") || die "--from isn't a version"
		fi
		if [[ -z $asked ]] && ! $building; then
			newest=$version
			version=$(with_images) || die "the images of the newest version aren't there yet. Try again in half an hour, or build them here with --build."
			[[ $version == "$newest" ]] || say "The images of the newest version aren't there yet, so this takes the one before."
		fi
		[[ -z $from ]] || (($(format_of "$version") >= $(format_of "$from"))) ||
			die "that version is older, and can't use the data that's here. Only a backup from its time can return to it."
		[[ -z $from || -z $(own_index) ]] || newer "$version" || die "that version is older, and could show everybody what your own search index has about people. To go back to the version before the last upgrade, use --back."
		# That version's script goes on from here. One from before there were people in the search index leaves the index as it is.
		newer "$version" || forgets "$version" || die "that version is older, and could show everybody what the search index has about people. To go back to the version before the last upgrade, use --back.$([[ -n $from ]] || echo " If it isn't older than what's running, say what that is: --from <version>.")"
		source_to "$version"
		# From here on, it's the new version's script.
		PANOPTES_FROM_IS_SURE=1 exec "$here/upgrade.sh" "$version" --continue --from "${from:-unknown}" --to "$to" --dir "$dir" $($backup || echo --no-backup) $(! $building || echo --build)
	fi

	trap 'rc=$?; ((rc == 0)) || give_up' EXIT
	revision=$(git -C "$top" rev-parse HEAD)
	# The versions of this script before could take what was checked out until just now for what's running, also
	# when that was a version that they hadn't got to start.
	if [[ -z ${PANOPTES_FROM_IS_SURE:-} ]] && { [[ $from == unknown ]] || [[ $from == "$(git -C "$top" rev-parse --verify --quiet 'HEAD@{1}' 2>/dev/null)" ]]; }; then
		before=$(running)
		from=${before:-$from}
	fi
	say "from $from to $revision"
	# Somebody may do this again because it didn't work. Then the way back is still to the version that did.
	before=$(way_back from)
	if [[ -n $before && $from != "$before" ]] && { [[ $from == "$revision" ]] || ! came_up; }; then
		keep=true
		say "the way back stays $before, from before $from"
	fi
	if $keep; then
		[[ $before == unknown ]] || (($(format_of "$revision") <= $(format_of "$before"))) || returning="--back --restore"
	elif [[ $from != unknown ]] && (($(format_of "$revision") > $(format_of "$from"))); then
		returning="--back --restore"
		say "The version from before can't use the data as this one leaves it. So the way back is the backup that's about to be made, and what's found after it would be lost."
		$backup || die "--no-backup isn't possible here"
	fi
	hold || say "An image of what's running is gone, because another one has its name. If you return to it with --back, that gets it again first."
	get_images "$revision" || die "there are no images of that version"
	"$here/setup.sh" --dir "$dir" >&2
	made=""
	! $backup || made=$("$here/backup.sh" --dir "$dir" ${to:+--to "$to"}) || die "there's no backup, so there's no upgrade. --no-backup does without."
	if ! $keep; then
		# Only now, or images that can't be had would leave the way back with the images of what's running. If the
		# last try got as far as this, some containers may be the new version's already.
		[[ $from == "$before" ]] || while read -r _ name; do
			# Without that image, there mustn't be one from an earlier upgrade in its place.
			docker tag "$name-running" "$name-previous" 2>/dev/null || drop "$name-previous"
		done < <(ours)
		printf 'from=%s\nbackup=%s\n' "$from" "$made" >"$dir/.previous"
	fi
	trap - EXIT

	# An older version that can use the data can be asked for by its name, too.
	[[ $from == unknown ]] || newer "$revision" || forget_the_search
	say "starting the new version"
	start "
To return to the version from before:

  $here/upgrade.sh $returning"
	grep -qx up "$dir/.previous" || echo up >>"$dir/.previous"
	let_go
	see_guarded
	say "upgraded to $revision. Now the eyes and the workers: docs/install.md, \"Upgrade\"."
}

back() {
	local name made scripts unsealer now missing=false
	[[ -f $dir/.previous ]] || die "there's no version to return to"
	from=$(way_back from) made=$(way_back backup)
	[[ $from != unknown ]] || die "it isn't known which version that was. Check out its source, build it, and run: docker compose up -d --wait"
	[[ -z $(git -C "$top" status --porcelain --untracked-files=no) ]] || die "there are changed files in $top. Put them away first: git stash"
	[[ -n $(ours) ]] || die "its containers are gone, so there's no telling which images to go back to. This makes them again, without starting them:

  docker compose -f $here/compose.yaml up --no-start"
	if [[ -n $(own_index) ]]; then
		$index_deleted || die "the version from before could show everybody what your own search index has about people, such as who signs in on a device. Delete that index first: stop Panoptes, delete the indices there whose names begin with hosts-v, and then add --index-deleted.

  docker compose -f $here/compose.yaml stop panoptes"
		[[ -z $(compose ps --status running --quiet panoptes) ]] || die "Panoptes is still running, so it has built your search index anew by now, with what's in there about people. Stop it, delete the indices there whose names begin with hosts-v, and then do this again.

  docker compose -f $here/compose.yaml stop panoptes"
	fi
	while read -r _ name; do
		docker image inspect "$name-previous" >/dev/null 2>&1 || missing=true
	done < <(ours)
	if $restore; then
		[[ -n $made && -r $made ]] || die "the backup from before the upgrade isn't there: ${made:-none was made}"
	elif (($(format_of HEAD) > $(format_of "$from"))); then
		die "the version from before can't use the data that's here now. This returns to it with the data from the backup before the upgrade, and loses what has been found since:

  $here/upgrade.sh --back --restore"
	fi
	# If another image has been built under a name since, that one can stand in for what's running.
	hold || while read -r _ name; do
		docker image inspect "$name-running" >/dev/null 2>&1 || docker tag "$name" "$name-running" 2>/dev/null || true
	done < <(ours)
	unsealer=$(ours | awk '$2 ~ /\/panoptes:/ { print $2; exit }')-running
	! $restore || docker image inspect "$unsealer" >/dev/null 2>&1 ||
		die "the image ${unsealer%-running} is gone, and it takes that to open the backup. Build it first: docs/install.md, step 3."
	if $missing; then
		say "the images of that version are gone, so it takes them again"
		now=$(git -C "$top" rev-parse HEAD)
		source_to "$from"
		get_images "$from" || {
			from=$now
			give_up
			die "there are no images of the version from before"
		}
		while read -r _ name; do
			docker tag "$name" "$name-previous"
			docker tag "$name-running" "$name"
		done < <(ours)
		source_to "$now"
	fi
	if $restore; then
		# The version from before may not have these yet, or anything to open a backup with.
		scripts=$(mktemp -d)
		cp -- "$here/common.sh" "$here/restore.sh" "$here/setup.sh" "$scripts/"
	fi
	$restore || start_comparing_anew
	$restore || leave_deleted_gear
	# Also where a search index was turned off since: it's still there.
	$restore || forget_the_search
	while read -r _ name; do docker tag "$name-previous" "$name"; done < <(ours)
	source_to "$from"
	if $restore; then
		cp -- "$secrets/backup_key" "$scripts/key"
		PANOPTES_ROLLBACK=1 PANOPTES_BACKUP_IMAGE=$unsealer "$scripts/restore.sh" "$made" --key-file "$scripts/key" --dir "$dir" --replace ||
			die "to try that again:

  COMPOSE_FILE=$COMPOSE_FILE PANOPTES_ROLLBACK=1 PANOPTES_BACKUP_IMAGE=$unsealer $scripts/restore.sh $made --key-file $scripts/key --dir $dir --replace"
		rm -rf -- "$scripts"
		rm -f -- "$dir/.previous"
		let_go
		say "back at $from, with the data from before the upgrade."
		exit 0
	fi
	say "starting the version from before"
	start "
If it can't work with the database as it is now, a backup from before the upgrade can replace it.
What has been found since then is lost:

  $here/restore.sh ${made:-<file>} --replace"
	rm -f -- "$dir/.previous"
	let_go
	say "back at $from. The database keeps its newer schema, which the version before can work with. If there are tables that it doesn't know, no device can be deleted until the next upgrade, neither by hand nor by its age: it can't tell what belongs to one."
	git -C "$top" cat-file -e "$from:cmd/panoptes/clock.go" 2>/dev/null ||
		say "That version doesn't look at the clock, so no old history is deleted while it runs, and the disk fills up. Don't stay on it for months."
	exit 0
}

version="" asked="" from="" to="" backup=true back=false restore=false building=false index_deleted=false continue=""
while (($#)); do
	case $1 in
	--from | --to | --dir)
		case $1 in
		--from) from=${2-} ;;
		--to) to=${2-} ;;
		--dir) dir=${2:?--dir needs a value} ;;
		esac
		shift 2 || die "$1 needs a value"
		;;
	--no-backup) backup=false && shift ;;
	--build) building=true && shift ;;
	--back) back=true && shift ;;
	--restore) restore=true && shift ;;
	--index-deleted) index_deleted=true && shift ;;
	--continue) continue=1 && shift ;; # for itself
	-h | --help) usage && exit 0 ;;
	-*) usage >&2 && exit 2 ;;
	*)
		[[ -z $version ]] || { usage >&2 && exit 2; }
		version=$1 asked=1
		shift
		;;
	esac
done
$back || ! $restore || die "--restore only goes with --back. To restore a backup, use restore.sh."
use_dir
need_docker
top=$(git -C "$here" rev-parse --show-toplevel 2>/dev/null) || die "this isn't a Git checkout, so there's no getting another version"
[[ -z $to ]] || to=$(realpath -m -- "$to")
if $back; then back; else upgrade; fi
exit 0
