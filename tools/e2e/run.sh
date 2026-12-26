#!/usr/bin/env bash
# Runs the end-to-end tests of one source tree: the whole stack from deploy/compose, plus what
# the tree's e2e/compose.yaml adds, in a Compose project of its own that's gone afterwards.
#
#   run.sh <tree> <directory for the logs>
#
# It exits with 0 if the tests passed, with 1 if they failed or the stack didn't start, and
# with 3 if Docker itself couldn't do its part, which says nothing about the tree.
# It waits while the machine is short of memory or disk space, and while two other stacks are up.
# `promote` runs the installed copy, on the tree of a train's candidate. While working on the
# tests, run it on a checkout: tools/e2e/run.sh . /tmp/e2e
#
# The host only runs this script. What comes from the tree is built and run in containers, and
# this checks what the tree asks of Docker first: nothing privileged, nothing from the host's
# file system beyond the tree, nothing in the host's namespaces, and ports only on loopback.
#
# The tree's e2e/ has:
#   Dockerfile    builds the image "e2e", with the tests and what they need. The context is the
#                 top of the tree.
#   compose.yaml  goes on top of deploy/compose/compose.yaml. The service "test", in the profile
#                 "test", runs the tests, and its exit code is the result. Services in the
#                 profile "late" start after all others are healthy, and nothing waits for them.
#
# Settings:
#   PANOPTES_E2E_CPUSET   the CPUs to use (default: all)
#   PANOPTES_E2E_SHARES   each container's weight for CPU time (default 512, half of Docker's)
#   PANOPTES_E2E_SLOW     1 adds the tests that take minutes
#   PANOPTES_E2E_TIMEOUT  how long the tests may take (default 5m)
#   PANOPTES_E2E_THEN     a script to run on the host once the tests have passed, while everything is
#                         still up, such as e2e/lifecycle/restore.sh. It's from the tree, so
#                         that's for a tree that you trust. `promote` never sets it.
#   PANOPTES_E2E_KEEP     1 leaves everything running, and says how to remove it
set -euo pipefail

die() {
	echo "e2e: $*" >&2
	[[ ! -d ${out:-} ]] || printf '%s\n' "$*" >"$out/error.log"
	exit 1
}
step() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }

# The installed copy is in share/e2e.
lib=$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)
[[ -f $lib/../lib/room.sh ]] && lib=$lib/../lib || lib=$lib/../../lib
# shellcheck source=../lib/room.sh
. "$lib/room.sh"

(($# == 2)) || {
	sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "${BASH_SOURCE[0]}" >&2
	exit 2
}
tree=$(cd "$1" && pwd -P)
mkdir -p "$2"
out=$(cd "$2" && pwd -P)
[[ -f $tree/e2e/compose.yaml && -f $tree/deploy/compose/compose.yaml ]] || die "$tree has no end-to-end tests"

project=panoptes-e2e-$$-$(date +%s)
work=$(mktemp -d "${TMPDIR:-/tmp}/$project.XXXXXX")
registry=panoptes.invalid # nobody can push to it, or pull from it
dev_image=$(grep -v -e '^#' -e '^[[:space:]]*$' "$tree/deploy/dev/image.lock" | head -n1)

# The tree's Compose files get these from here, and nothing else.
unset "${!COMPOSE_@}" "${!OPENSEARCH_@}"
for name in "${!PANOPTES_@}"; do
	# lib/room.sh looks at PANOPTES_ROOM_FIRST only when it's asked. Without it, a train's own end-to-end tests waited for the memory that
	# is kept free for that train.
	case $name in PANOPTES_E2E_* | PANOPTES_ROOM_FIRST) ;; *) unset "$name" ;; esac
done
export PANOPTES_REGISTRY=$registry PANOPTES_VERSION=$project
export PANOPTES_UI_PORT=0 PANOPTES_NATS_PORT=0 PANOPTES_ENROLL_PORT=0 OPENSEARCH_HEAP=512m

compose() {
	docker compose --progress quiet --project-name "$project" --env-file "$work/stack/.env" \
		--file "$tree/deploy/compose/compose.yaml" --file "$tree/e2e/compose.yaml" --file "$work/limits.yaml" "$@"
}

# remove PROJECT: takes away everything of a project that this script made. Compose may still
# be at something when a run is stopped, so it tries a few times.
# Returns 2 if all that's left are names of images, and 1 if it's more.
remove() {
	local try rc=1
	[[ $1 == panoptes-e2e-* ]] || return 1
	for try in 1 2 3 4 5; do
		# With a 0: in a trap, a plain return gives what went on before the trap.
		rc=0
		remove_once "$1" 2>"$work/remove.log" || rc=$?
		((rc != 0)) || return 0
		sleep "$try"
	done
	cat "$work/remove.log" >&2
	return "$rc"
}

# remove_old PROJECT: the same for one that an earlier run left behind. What can't be removed is tried again after a day, and not
# by every run: Docker, or whoever stands in front of it, says no each time.
remove_old() {
	local tried=${ROOM_DIR:-/tmp/panoptes-room-$(id -u)}/left/$1
	[[ -z $(find "$tried" -mmin -1440 2>/dev/null) ]] || return 0
	step "removing $1, which an earlier run left behind"
	if remove "$1"; then
		rm -f "$tried"
	else
		{ mkdir -p "${tried%/*}" && touch "$tried"; } 2>/dev/null || true
		find "${tried%/*}" -type f -mmin +10080 -delete 2>/dev/null || true # of those that are long gone
	fi
}
remove_once() {
	local filter="label=com.docker.compose.project=$1" rc=0
	docker ps -aq --filter "$filter" | xargs -r docker rm -f -v >/dev/null || rc=1
	docker volume ls -q --filter "$filter" | xargs -r docker volume rm -f >/dev/null || rc=1
	docker network ls -q --filter "$filter" | xargs -r docker network rm >/dev/null || rc=1
	# By name, so that an image which something else has too only loses this name.
	# e2e/lifecycle/upgrade.sh leaves some more, which the containers used until now.
	docker image ls --format '{{.Repository}}:{{.Tag}}' --filter "reference=$registry/*:$1" --filter "reference=$registry/*:$1-previous" | xargs -r docker image rm >/dev/null || ((rc != 0)) || rc=2
	return "$rc"
}

exec {screen}>&1
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM PIPE
	# Without Docker, nothing works, whatever the tree has.
	if ((rc == 1)) && ! docker version >/dev/null 2>&1; then
		echo "e2e: Docker doesn't answer, so this says nothing about the tree" >&2
		rc=3
	fi
	# Output may be going to a process that's been stopped too.
	exec 1>&"$screen" 2>&1
	if [[ ${PANOPTES_E2E_KEEP:-} == 1 ]]; then
		echo "e2e: kept the project $project and $work. To remove it, once this shell's process $$ is gone, run any other end-to-end test."
		exit "$rc"
	fi
	[[ -z ${running:-} ]] || kill "$running" 2>/dev/null || true
	step "removing everything"
	leave_stack "$project"
	local left=0
	remove "$project" || left=$?
	if ((left == 2)); then
		# It keeps its disk space, but says nothing about the tests. A later run tries again.
		echo "e2e: the names of some images of $project are left" >&2
	elif ((left != 0)); then
		echo "e2e: couldn't remove all of $project" >&2
		((rc != 0)) || rc=1 # a 3 stays a 3
	fi
	rm -rf -- "$work"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# bg CMD...: runs a command that a signal to this script can interrupt.
bg() {
	local rc=0
	"$@" &
	running=$!
	wait "$running" || rc=$?
	running=""
	return "$rc"
}

# What a run left behind that was killed too fast to clean up. The project's name has the
# process that made it.
# Networks count too: a run can be killed while it removes itself, and Docker's addresses are few.
{
	docker ps -a --format '{{.Label "com.docker.compose.project"}}' --filter label=com.docker.compose.project
	docker network ls --format '{{.Label "com.docker.compose.project"}}' --filter label=com.docker.compose.project
	docker volume ls --format '{{.Label "com.docker.compose.project"}}' --filter label=com.docker.compose.project
	docker image ls --format '{{.Tag}}' --filter "reference=$registry/*:panoptes-e2e-*" | sed 's/-previous$//'
} | sort -u |
	while read -r old; do
		[[ $old =~ ^panoptes-e2e-([0-9]+)-[0-9]+$ ]] || continue
		[[ $(ps -o args= -p "${BASH_REMATCH[1]}") != *run.sh* ]] || continue
		remove_old "$old"
	done

# may_start: whether there's room for this run now. If not, it says why.
may_start() {
	take_stack "$project" "$tree" || return
	take_room || {
		leave_stack "$project"
		return 1
	}
}
await "$project" 0 may_start

step "$project: writing the settings and secrets"
# In a container, like everything else from the tree. The paths are the same as out here.
docker run --rm --cpu-shares "${PANOPTES_E2E_SHARES:-512}" --network none --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges \
	--volume "$tree:$tree:ro" --volume "$work:$work" --entrypoint bash "$dev_image" \
	"$tree/deploy/compose/setup.sh" --address 127.0.0.1 --dir "$work/stack" >"$out/setup.log" 2>&1 ||
	die "setup.sh failed: $(tail -n 5 "$out/setup.log")"

step "checking what the tree asks for"
echo "services: {}" >"$work/limits.yaml"
compose --profile '*' config --format json >"$work/config.json" 2>"$out/config.log" || die "the Compose files don't work: $(cat "$out/config.log")"
# shellcheck disable=SC2016 # jq's variables
bad=$(jq -r --arg tree "$tree/" --arg work "$work/" --arg ours "$registry/" '
	def inside: startswith($tree) or startswith($work);
	def seccomp_file: test("^seccomp=(\\./)?seccomp/(browser|ocr|decoder)\\.json$");
	# A volume in memory, with a limit of up to 1 GB.
	def in_memory: (keys == ["device", "o", "type"]) and .type == "tmpfs" and .device == "tmpfs"
		and (.o | split(",") | all(.[]; test("^((uid|gid|mode)=[0-9]+|size=[0-9]+[kmg]?|nosuid|nodev|noexec)$"))
			and ([.[] | select(startswith("size=")) | capture("^size=(?<n>[0-9]+)(?<u>[kmg]?)$")
				| (.n | tonumber) * {"": 1, "k": 1024, "m": 1048576, "g": 1073741824}[.u]] | length == 1 and .[0] > 0 and .[0] <= 1073741824));
	def allowed: ["NET_RAW", "NET_ADMIN", "NET_BIND_SERVICE", "CHOWN"];
	(.services | to_entries[] | .key as $name | .value | (
		(select(.privileged // false) | "is privileged"),
		(select(.build != null) | "is built by Compose"),
		(select(.container_name != null) | "has a fixed name"),
		(.mem_limit, .memswap_limit | select(. != null and (tonumber > 4294967296 or tonumber < 0)) | "wants more than 4 GB of memory: \(.)"),
		(select(.provider != null or .use_api_socket == true) | "gets to Docker itself"),
		(.pid, .ipc, .uts, .userns_mode, .cgroup | select(. != null) | "shares a namespace: \(.)"),
		(.cgroup_parent, .runtime | select(. != null) | "asks for \(.)"),
		(select(((.devices // []) + (.device_cgroup_rules // []) + (.gpus // [])) | length > 0) | "has devices"),
		(.network_mode // "none" | select((. == "none" or startswith("service:")) | not) | "is on the network \(.)"),
		(((.cap_add // []) - allowed)[] | "has the capability \(.)"),
		(.network_mode == "none" and .read_only == true and ((.cap_add // []) | length) == 0) as $closed
		| (.security_opt // [] | .[] | select((startswith("no-new-privileges") or . == "apparmor=docker-default" or ($closed and seccomp_file)) | not) | "has the security option \(.)"),
		(.ports // [] | .[] | select(.host_ip != "127.0.0.1" or ((.published // "0") != "0")) | "publishes port \(.target) on \(.host_ip // "every address"):\(.published)"),
		(.volumes // [] | .[] | select(.type == "bind" and ((.source + "/") | inside | not)) | "mounts \(.source)"),
		(.volumes // [] | .[] | select(.type | IN("bind", "volume", "tmpfs") | not) | "has a mount of the type \(.type)"),
		# The decoder is not shipped, so its image has no registry. It never comes from anywhere, and no test starts it.
		(select((.image == "panoptes-decoder" and .pull_policy == "never" and $closed) | not)
			| .image | select((startswith($ours) or test("@sha256:[0-9a-f]{64}$")) | not) | "has the image \(.), without a digest")
	) | "the service \($name) \(.)"),
	((.volumes // {}), (.networks // {}) | to_entries[] | select(.value.external == true) | "\(.key) is somebody else\u0027s"),
	((.volumes // {}) | to_entries[] | select(((.value.driver_opts // {}) | . != {} and (in_memory | not)) or (.value.driver // "local") != "local") | "the volume \(.key) has a driver or options"),
	((.networks // {}) | to_entries[] | select((.value.driver // "bridge") != "bridge") | "the network \(.key) has the driver \(.value.driver)"),
	((.networks // {}), (.volumes // {}) | to_entries[] | select(.value.name != null and (.value.name | startswith("panoptes-e2e-") | not)) | "\(.key) has the fixed name \(.value.name)"),
	((.secrets // {}), (.configs // {}) | to_entries[] | select(.value.file != null and (.value.file | inside | not)) | "\(.key) is the file \(.value.file)")
' "$work/config.json") || die "couldn't check the Compose files"
[[ -z $bad ]] || die "this isn't allowed here:
$bad"

# A system call filter of the tree can only be narrower than Docker's own, but for the
# namespaces that a browser's sandbox needs.
while read -r filter; do
	file=$tree/deploy/compose/$filter
	[[ -f $file && ! -L $file && ! -L $(dirname "$file") ]] || die "there's no file $filter"
	bad=$(jq -r '["mount", "umount2", "pivot_root", "ptrace", "bpf", "setns", "keyctl", "add_key", "request_key", "io_uring_setup", "userfaultfd",
			"perf_event_open", "init_module", "finit_module", "kexec_load", "open_by_handle_at", "process_vm_readv", "process_vm_writev"] as $never
		| (select(.defaultAction != "SCMP_ACT_ERRNO") | "allows everything that it doesn\u0027t name"),
		  (.syscalls // [] | .[] | select(.action != "SCMP_ACT_ERRNO") | (.names // []) + [.name // empty] | .[] | select(IN($never[])) | "allows \(.)")' "$file") || die "can't read $filter"
	[[ -z $bad ]] || die "this isn't allowed in $filter here:
$bad"
done < <(jq -r '.services[] | .security_opt // [] | .[] | select(startswith("seccomp=")) | ltrimstr("seccomp=") | ltrimstr("./")' "$work/config.json" | sort -u)

# subnets: 16 networks of 32 addresses each, that no other run of this has right now. Docker's
# own pools run out on a busy host. 198.18.0.0/15 is for benchmarks, so nothing real is there.
subnets() {
	local n used try block next
	used=$(docker network ls -q --filter name=panoptes-e2e- | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' 2>/dev/null || true)
	used+=$(ip -4 route show 2>/dev/null || true)
	for ((try = 0; try < 512; try++)); do
		n=$((($$ + try) % 255 * 2 + 2)) # not 198.18.0, which is for installations
		block=198.$((18 + n / 256)).$((n % 256)) next=198.$((18 + n / 256)).$((n % 256 + 1))
		[[ $used == *"$block."* || $used == *"$next."* ]] || break
	done
	for n in 0 32 64 96 128 160 192 224; do printf '%s/27\n' "$block.$n" "$next.$n"; done
}

# Every network gets its addresses from here, and every service its limits. One that sets how much
# memory it gets keeps that, up to 4 GB, so that the tests show whether it's enough.
subnets | jq -Rn --slurpfile config "$work/config.json" --arg cpus "${PANOPTES_E2E_CPUSET:-}" --argjson shares "${PANOPTES_E2E_SHARES:-512}" '[inputs] as $subnets
	| ($config[0].networks // {} | keys) as $networks
	| if ($networks | length) > ($subnets | length) then error("too many networks") else . end
	| { services: ($config[0].services | map_values((if .mem_limit then {} else {mem_limit: "2g"} end) + {cpu_shares: $shares, oom_score_adj: 600} + if $cpus == "" then {} else {cpuset: $cpus} end)),
	    networks: ($networks | to_entries | map({key: .value, value: {ipam: {config: [{subnet: $subnets[.key]}]}}}) | from_entries) }' \
	>"$work/limits.yaml"

step "building the images"
names=$(jq -r --arg ours "$registry/" '[.services[].image | select(startswith($ours)) | ltrimstr($ours) | split(":")[0] | select(. != "e2e")] | unique | join(",")' "$work/config.json")
plan=$(cd "$tree" && CMDS=${names:-panoptes} docker buildx bake --print -f deploy/images/docker-bake.hcl 2>"$out/build.log") || die "the bake file doesn't work: $(cat "$out/build.log")"
bad=$(jq -r '.target | to_entries[] | .key as $name | .value
	| (((keys - ["args", "context", "dockerfile", "labels", "platforms", "tags", "target"])[] | "\($name) sets \(.)"),
	   (select(.context != "." or (.dockerfile | test("^/|\\.\\."))) | "\($name) is built from \(.context) with \(.dockerfile)"))' <<<"$plan")
[[ -z $bad ]] || die "this isn't allowed in the bake file here:
$bad"
build() {
	if [[ -n $names ]]; then
		(cd "$tree" && CMDS=$names docker buildx bake --progress plain --load -f deploy/images/docker-bake.hcl) || return
	fi
	docker buildx build --progress plain --load -f "$tree/e2e/Dockerfile" -t "$registry/e2e:$project" "$tree"
}
bg build >>"$out/build.log" 2>&1 || {
	tail -n 30 "$out/build.log" >&2
	die "the images don't build (all of it is in $out/build.log)"
}

# logs: what every container said, in a file for each service.
logs() {
	local service
	compose --profile '*' ps --all >"$out/ps.log" 2>&1 || true
	while read -r service; do
		compose --profile '*' logs --no-color --no-log-prefix --timestamps "$service" >"$out/$service.log" 2>&1 || true
	done < <(jq -r '.services | keys[] | select(. != "test")' "$work/config.json")
}
failed() {
	logs
	cat "$out/ps.log" >&2
	die "$* (the logs are in $out)"
}

step "starting the stack"
bg compose up --detach --wait --wait-timeout 180 >"$out/up.log" 2>&1 || {
	cat "$out/up.log" >&2
	if grep -q 'Error response from daemon' "$out/up.log"; then
		echo "e2e: Docker couldn't start the stack" >&2
		exit 3
	fi
	failed "the stack didn't start"
}
mapfile -t late < <(jq -r '.services | to_entries[] | select(.value.profiles // [] | index("late")) | .key' "$work/config.json")
if ((${#late[@]})); then
	compose --profile late up --detach --no-deps "${late[@]}" >>"$out/up.log" 2>&1 || {
		cat "$out/up.log" >&2
		failed "couldn't start ${late[*]}"
	}
fi

step "testing"
rc=0
bg timeout --kill-after 10s "${PANOPTES_E2E_TIMEOUT:-5m}" \
	docker compose --progress quiet --project-name "$project" --env-file "$work/stack/.env" \
	--file "$tree/deploy/compose/compose.yaml" --file "$tree/e2e/compose.yaml" --file "$work/limits.yaml" \
	--profile test run --rm --no-deps --no-TTY test > >(tee "$out/test.log") 2>&1 || rc=$?
if ((rc != 0)) && { grep -qE 'error waiting for container|failed to connect to the docker API|error during connect|Cannot connect to the Docker daemon' "$out/test.log" || ! docker version >/dev/null 2>&1; }; then
	echo "e2e: the connection to Docker was lost in the middle of the tests" >&2
	exit 3
fi
((rc == 0)) || failed "the tests failed"
if [[ -n ${PANOPTES_E2E_THEN:-} ]]; then
	step "running $PANOPTES_E2E_THEN"
	COMPOSE_PROJECT_NAME=$project E2E_TREE=$tree E2E_STACK=$work/stack E2E_OUT=$out \
		COMPOSE_FILE=$tree/deploy/compose/compose.yaml:$tree/e2e/compose.yaml:$work/limits.yaml \
		bg "$PANOPTES_E2E_THEN" || failed "$PANOPTES_E2E_THEN failed"
fi
logs
step "passed"
