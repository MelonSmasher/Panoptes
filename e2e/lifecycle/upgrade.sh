#!/usr/bin/env bash
# Upgrades an installation to another version while the eye of the old version is at work, returns
# it to the old version, and then upgrades all of it, the eye last.
#
#   e2e/lifecycle/upgrade.sh <old version> <new version> <directory for the logs> [run.sh]
#
# It works on a clone of its own, and runs tools/e2e/run.sh on it, or the copy that's named. The
# tests and the lab are those of the new version from the start, because the old ones don't have
# what this needs.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

if [[ -z ${E2E_TREE:-} ]]; then
	(($# >= 3)) || { sed -n '2,/^\. /{/^\. /d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}" >&2 && exit 2; }
	repo=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
	old=$(git -C "$repo" rev-parse --verify "$1^{commit}") new=$(git -C "$repo" rev-parse --verify "$2^{commit}")
	mkdir -p "$3"
	out=$(cd "$3" && pwd -P)
	work=$(mktemp -d "${TMPDIR:-/tmp}/panoptes-upgrade.XXXXXX")
	trap 'rm -rf -- "$work"' EXIT
	git=(git -C "$work/tree" -c advice.detachedHead=false -c user.name=e2e -c user.email=e2e@example.com -c core.hooksPath=/dev/null)
	git clone --quiet --shared --no-checkout "$repo" "$work/tree"
	"${git[@]}" fetch --quiet "$repo" "$new" "$old"
	"${git[@]}" checkout --quiet --detach "$old"
	"${git[@]}" rm -rq --ignore-unmatch e2e
	"${git[@]}" checkout --quiet "$new" -- e2e
	# The tests use packages of the new version, so they're built from its whole source, in e2e/new.
	mkdir "$work/tree/e2e/new"
	git -C "$repo" archive "$new" go.mod go.sum cmd gen internal e2e | tar -x -C "$work/tree/e2e/new"
	# The programs under cmd/, whichever they are, stay the old version's.
	sed -i 's|^\(go build .*-o /out/\) ./e2e/lab \(./cmd/.*\)$|\1 \2\ncd e2e/new\n\1 ./e2e/lab|' "$work/tree/e2e/Dockerfile"
	grep -qx 'cd e2e/new' "$work/tree/e2e/Dockerfile" || { echo "e2e/Dockerfile has changed, and this has to follow it" >&2 && exit 1; }
	# Of the ordinary tests, only those that make the installation: others may be about what the old
	# version doesn't do yet.
	sed -i 's/^\( *command: \[e2e.test, .*\)\]$/\1, -test.run, "^(TestNewInstallation|TestDevicesAreFound)$$"]/' "$work/tree/e2e/compose.yaml"
	grep -q 'TestNewInstallation' "$work/tree/e2e/compose.yaml" || { echo "e2e/compose.yaml has changed, and this has to follow it" >&2 && exit 1; }
	"${git[@]}" add --all --force e2e
	"${git[@]}" commit --quiet --allow-empty --message "The old version, with the new tests"
	cp -- "$repo/e2e/lifecycle/"*.sh "$work/"
	E2E_NEW=$new PANOPTES_E2E_THEN=$work/upgrade.sh "${4:-$repo/tools/e2e/run.sh}" "$work/tree" "$out"
	exit
fi

deploy=$E2E_TREE/deploy/compose
# run.sh gave each service of the old version a limit to its memory, and those would go before the
# new version's own. The lab's hosts keep theirs: a change would make Compose replace them, and the
# eye shares one's network.
limits=${COMPOSE_FILE##*:}
lab=$(compose --profile '*' config --format json | jq '[.services | to_entries[] | select(.value.image | test("/e2e:")) | .key]')
# The new version gets two processors, as on a small server. What goes by their number has blocked it there for good.
two=$(tr , '\n' <<<"${PANOPTES_E2E_CPUSET:-0-1}" | awk -F- '{ for (i = $1; i <= $NF; i++) print i }' | sed -n 1,2p | paste -sd,)
jq --argjson lab "$lab" --arg two "$two" '.services |= with_entries(if IN(.key; $lab[]) then . else del(.value.mem_limit) end) | .services.panoptes.cpuset = $two' "$limits" >"$limits.new"
mv "$limits.new" "$limits"
old=$(git -C "$E2E_TREE" rev-parse HEAD)
image() { compose ps --quiet "$1" | xargs docker inspect --format '{{.Image}}'; }
is() { [[ $1 == "$2" ]] || { echo "$3" >&2 && exit 1; }; }
git=(git -C "$E2E_TREE" -c advice.detachedHead=false -c user.name=e2e -c user.email=e2e@example.com -c core.hooksPath=/dev/null)
# upgrade [VERSION]: the way somebody does it whose version has no upgrade.sh yet.
upgrade() {
	"${git[@]}" checkout --quiet --detach "$E2E_NEW"
	"$deploy/upgrade.sh" "${1:-$E2E_NEW}" --from "$old" --to "$E2E_OUT/backups" --dir "$E2E_STACK"
}

# Git can replace a file while the container still has its old copy mounted.
check_files() {
	local mounts service from to
	mounts=$(compose config --format json | jq -r --arg tree "$E2E_TREE/" '
		.services | to_entries[] | .key as $service | .value.volumes[]? |
		select(.type == "bind" and (.source | startswith($tree))) |
		[$service, .source, .target] | @tsv')
	while IFS=$'\t' read -r service from to; do
		[[ -f $from ]] || continue
		compose exec --no-TTY "$service" cat "$to" </dev/null | cmp -s "$from" - ||
			{ echo "$service doesn't see the checked-out version of $to" >&2 && return 1; }
	done <<<"$mounts"
}

lifecycle before
before=$(image panoptes) eye=$(image eye) worker=$(image worker)

step "trying a version that doesn't build"
"${git[@]}" checkout --quiet --detach "$E2E_NEW"
echo "this isn't Go" >"$E2E_TREE/cmd/panoptes/broken.go"
"${git[@]}" add cmd/panoptes/broken.go
"${git[@]}" commit --quiet --message "Broken"
! upgrade "$("${git[@]}" rev-parse HEAD)" || { echo "that can't have worked" >&2 && exit 1; }
is "$(image panoptes) $("${git[@]}" rev-parse HEAD)" "$before $old" "the old version isn't what's running, or its source isn't here"

# What the data looks like, by version. See deploy/compose/data-format.
format_of() { "${git[@]}" show "$1:deploy/compose/data-format" 2>/dev/null | grep -m 1 -xE '[0-9]+' || echo 1; }
# Since format 6, the central services don't hear eyes and workers from before it. Then those go along.
together=false
(($(format_of "$E2E_NEW") < 6 || $(format_of "$old") >= 6)) || together=true

step "upgrading the central services"
upgrade
[[ $(image panoptes) != "$before" ]] || { echo "that's still the old version" >&2 && exit 1; }
is "$(image eye) $(image worker)" "$eye $worker" "the eye or the worker isn't the old one any more"
! $together || compose --profile late up --detach --no-deps --wait eye worker
check_files
step "giving the old worker a site"
in_database() { compose exec --no-TTY postgres psql -U panoptes_owner -d panoptes -Atqc "$1"; }
give_site() {
	in_database "INSERT INTO worker_sites (org_id, worker_id, site_id) SELECT DISTINCT a.org_id, a.worker_id, r.site_id FROM worker_address_spaces a JOIN ranges r USING (org_id, address_space_id) WHERE r.cidr >>= '192.0.2.20' ON CONFLICT DO NOTHING"
	in_database "SELECT 'the worker has ' || count(*) || ' site' FROM worker_sites" | tee -a "$E2E_OUT/sites.log"
}
# lanes WHEN: how many jobs since the last call were for a site's own worker, how many for anybody, and what the worker knows.
since=$(in_database "SELECT now()")
lanes() {
	in_database "SELECT '$1: ' || count(*) FILTER (WHERE for_site_id IS NOT NULL AND finished_at IS NOT NULL) || ' done for the site, ' || count(*) FILTER (WHERE for_site_id IS NULL AND finished_at IS NOT NULL) || ' done for anybody; the worker knows sites: ' || (SELECT string_agg(knows_sites::text, ' ') FROM workers) FROM enrichment_jobs WHERE issued_at > '$since'" | tee -a "$E2E_OUT/sites.log"
	since=$(in_database "SELECT now()")
}
give_site
lifecycle after
lanes "new center, old worker"
healthy after-the-upgrade

step "returning to the old version"
if (($(format_of "$E2E_NEW") > $(format_of "$old"))); then
	new=$(image panoptes)
	! "$deploy/upgrade.sh" --back --dir "$E2E_STACK" || { echo "the old version can't use this data, and was started" >&2 && exit 1; }
	is "$(image panoptes) $("${git[@]}" rev-parse HEAD)" "$new $E2E_NEW" "it refused, and changed something"
	"$deploy/upgrade.sh" --back --restore --dir "$E2E_STACK"
else
	"$deploy/upgrade.sh" --back --dir "$E2E_STACK"
fi
is "$(image panoptes) $("${git[@]}" rev-parse HEAD)" "$before $old" "that isn't the old version"
! $together || compose --profile late up --detach --no-deps --wait eye worker
is "$(image eye) $(image worker)" "$eye $worker" "the eye or the worker isn't the old one again"
check_files
lifecycle after
healthy after-the-return

step "upgrading everything"
upgrade
compose --profile late up --detach --no-deps --wait eye worker
[[ $(image eye) != "$eye" && $(image worker) != "$worker" ]] || { echo "that's still the old eye, or the old worker" >&2 && exit 1; }
check_files
lifecycle after
lanes "all new, and the worker has a site"
healthy at-the-end

step "returning only the central services, with the new worker and its site"
"$deploy/upgrade.sh" --back --dir "$E2E_STACK"
[[ $(image worker) != "$worker" ]] || { echo "that's the old worker" >&2 && exit 1; }
lifecycle after
lanes "old center, new worker with a site"
healthy at-the-very-end
