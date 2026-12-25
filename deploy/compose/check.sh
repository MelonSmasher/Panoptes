#!/usr/bin/env bash
# Brings the stack up with throwaway data and checks it: it gets healthy, publishes nothing
# beyond the management address, keeps its databases away from the host, finds its data
# again when the containers are replaced, and shuts down cleanly. Then it removes everything
# it made: containers, volumes, networks, the images and the secrets.
#
# It needs Docker, so it runs on the host. It uses a project name and free ports of its own,
# and touches nothing else that runs there.
set -euo pipefail

usage() {
	cat <<'EOF'
usage: check.sh [--search]

  --search  Include OpenSearch, which takes longer and needs 2 GB of memory.
EOF
}

search=false
case ${1:-} in
"") ;;
--search) search=true ;;
-h | --help)
	usage
	exit 0
	;;
*)
	usage >&2
	exit 2
	;;
esac

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
id=$(date +%s)-$$
project=panoptes-check-$id
work=$(mktemp -d "${TMPDIR:-/tmp}/$project.XXXXXX")
export PANOPTES_REGISTRY=panoptes.invalid PANOPTES_VERSION=$id PANOPTES_NATS_PORT=0 PANOPTES_ENROLL_PORT=0 PANOPTES_UI_PORT=0 OPENSEARCH_HEAP=512m
export COMPOSE_PROFILES="" PANOPTES_OPENSEARCH_URL=""
$search && COMPOSE_PROFILES=search PANOPTES_OPENSEARCH_URL=http://opensearch:9200

compose() {
	docker compose --progress quiet --project-name "$project" --env-file "$work/.env" --file "$here/compose.yaml" "$@"
}
step() { echo "== $*"; }
# images: every image of this run. The bake file decides which ones there are.
images() { docker image ls --format '{{.Repository}}:{{.Tag}}' --filter "reference=$PANOPTES_REGISTRY/*:$id"; }
fail() {
	echo "FAILED: $*" >&2
	exit 1
}

cleanup() {
	local rc=$? left
	trap - EXIT
	trap '' INT TERM
	if ((rc != 0)) && [[ -f $work/.env ]]; then
		compose ps --all >&2 || true
		compose logs --no-color --tail 40 >&2 || true
	fi
	((rc == 0)) || echo "FAILED, exit code $rc. The logs are above." >&2
	step "removing everything"
	if [[ -f $work/.env ]]; then
		compose --profile '*' down --volumes --remove-orphans || rc=1
	fi
	images | xargs -r docker image rm >/dev/null || rc=1
	rm -rf -- "$work"
	left=$({
		docker ps --all --quiet --filter "label=com.docker.compose.project=$project"
		docker volume ls --quiet --filter "label=com.docker.compose.project=$project"
		docker network ls --quiet --filter "label=com.docker.compose.project=$project"
		images
	})
	if [[ -n $left ]]; then
		echo "FAILED: left behind: $left" >&2
		rc=1
	fi
	((rc == 0)) && echo "passed"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# containers: every container of the project, as "<service> <ID>".
containers() {
	docker ps --all --no-trunc --filter "label=com.docker.compose.project=$project" \
		--format '{{.Label "com.docker.compose.service"}} {{.ID}}'
}
id_of() { containers | awk -v s="$1" '$1 == s { print $2 }'; }

step "building the images"
(cd "$here/../.." && docker buildx bake --progress quiet --load -f deploy/images/docker-bake.hcl)

step "writing the settings and secrets"
"$here/setup.sh" --address 127.0.0.1 --dir "$work" >/dev/null

step "starting"
compose up --detach --wait --wait-timeout 300

step "checking the containers"
want="enrollment migrate nats nats-auth nats-disk nats-volume panoptes postgres postgres-disk vulndata"
$search && want="enrollment migrate nats nats-auth nats-disk nats-volume opensearch panoptes postgres postgres-disk vulndata"
have=$(containers | cut -d ' ' -f 1 | sort | paste -sd ' ')
[[ $have == "$want" ]] || fail "running $have, want $want"
published=0
while read -r service container; do
	read -r status user privileged < <(docker inspect -f '{{.State.Status}} {{.Config.User}} {{.HostConfig.Privileged}}' "$container")
	case $service in
	migrate | nats-volume | nats-disk | postgres-disk) [[ $status == exited ]] || fail "$service is $status" ;;
	*) [[ $(docker inspect -f '{{.State.Health.Status}}' "$container") == healthy ]] || fail "$service isn't healthy" ;;
	esac
	[[ $service == nats-volume || ($user != "" && $user != 0 && $user != 0:* && $user != root*) ]] || fail "$service runs as root"
	[[ $privileged == false ]] || fail "$service is privileged"
	while read -r volume; do
		[[ -z $volume || $volume == "${project}_"* ]] || fail "$service keeps data in a volume without a name"
	done < <(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{println .Name}}{{end}}{{end}}' "$container")
	while read -r host_ip; do
		[[ -n $host_ip ]] || continue
		[[ $host_ip == 127.0.0.1 ]] || fail "$service publishes a port on $host_ip"
		published=$((published + 1))
	done < <(docker inspect -f '{{range $p, $b := .NetworkSettings.Ports}}{{range $b}}{{println .HostIp}}{{end}}{{end}}' "$container")
done < <(containers)
((published == 3)) || fail "$published ports are published, want only those of the web UI, NATS and enrollment"

step "checking the web UI from outside"
ui=https://$(compose port panoptes 8080)
get() { curl -fsS --max-time 10 --cacert "$work/secrets/ca/ca.crt" "$@"; }
[[ $(get "$ui/") == *'<div id="root">'* ]] || fail "$ui/ isn't the web UI"
[[ $(get -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' -d '{}' \
	"$ui/panoptes.api.v1.SessionService/GetSession") == *'"setupNeeded":true'* ]] || fail "a new installation doesn't ask to be set up"
setup_code=$(compose logs --no-color panoptes | grep -o '"setup_code":"[^"]*"' | head -n 1 | cut -d '"' -f 4)
[[ -n $setup_code ]] || fail "the log has no setup code"

step "setting it up, and asking for a token for an eye"
post() { # post SERVICE/METHOD JSON
	get -b "$work/cookies" -c "$work/cookies" -H 'Content-Type: application/json' -H 'Connect-Protocol-Version: 1' -d "$2" "$ui/panoptes.api.v1.$1"
}
post SessionService/SetUp "{\"code\":\"$setup_code\",\"organization\":\"Example\",\"username\":\"sam\",\"password\":\"a long enough password\"}" >/dev/null ||
	fail "it can't be set up"
site=$(post SettingsService/CreateSite '{"name":"Home"}' | grep -o '"siteId":"[^"]*"' | cut -d '"' -f 4)
[[ -n $site ]] || fail "it has no first site"
token=$(post EyeService/CreateEnrollmentToken "{\"siteId\":\"$site\"}")
# The api only knows the port that it's told, and here that's 0.
[[ $token == *'"secret":"panoptes1_'* && $token == *"\"serverUrl\":\"https://127.0.0.1:$PANOPTES_ENROLL_PORT\""* ]] ||
	fail "it has no token for an eye, or the wrong address: $token"

step "checking NATS from outside"
port=$(compose port nats 4222)
exec 3<>"/dev/tcp/127.0.0.1/${port##*:}"
IFS= read -r -t 10 info <&3 || fail "NATS said nothing on $port"
exec 3>&-
[[ $info == *'"auth_required":true'* ]] || fail "NATS doesn't ask for a login: $info"
[[ $info == *'"tls_required":true'* ]] || fail "NATS doesn't insist on TLS: $info"
compose exec -T nats sh -c 'ls -d /data/jetstream/*/streams/EVT' >/dev/null || fail "the streams aren't on the volume"

step "checking the enrollment endpoint from outside"
port=$(compose port enrollment 8443)
openssl s_client -connect "$port" -CAfile "$work/secrets/ca/ca.crt" -verify_ip 127.0.0.1 -verify_return_error \
	</dev/null >/dev/null 2>"$work/log" || fail "no TLS connection to $port: $(cat "$work/log")"

step "checking that the host can't reach the databases"
nats_image=$(docker inspect -f '{{.Config.Image}}' "$(id_of nats)")
probe() { # probe NETWORK SERVICE PORT, from a container in that network
	local address
	address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(id_of "$2")")
	[[ -n $address ]] || fail "$2 has no address"
	docker run --rm --network "$1" --label "com.docker.compose.project=$project" "$nats_image" \
		nc -z -w 2 "$address" "$3"
}
# reach [WHEN]: every service finds each one that its settings name, by that name and from its own networks.
reach() {
	local service container names lost asked=0 services
	services=$(compose config --services | paste -sd '|')
	while read -r service container; do
		[[ $(docker inspect -f '{{.State.Running}}' "$container") == true ]] || continue
		mapfile -t names < <(
			docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$container" | while IFS='=' read -r _ value; do
				secret=$work/secrets/${value#/run/secrets/}
				if [[ $value == /run/secrets/* && -f $secret ]]; then cat "$secret"; else echo "$value"; fi
			done | tr '/@,' '\n' | grep -xE "($services)(:[0-9]+)?" | sort -u
		)
		((${#names[@]})) || continue
		asked=$((asked + ${#names[@]}))
		# shellcheck disable=SC2016 # it's for the shell in there
		lost=$(docker run --rm --network "container:$container" --label "com.docker.compose.project=$project" "$nats_image" sh -c '
			for name; do
				case $name in
				*:*) nc -z -w 2 "${name%:*}" "${name#*:}" ;;
				*) getent hosts "$name" ;;
				esac >/dev/null 2>&1 || echo "$name"
			done' - "${names[@]}")
		[[ -z $lost ]] || fail "$service can't reach ${lost//$'\n'/, }${1:+ $1}"
	done < <(containers)
	((asked >= 5)) || fail "the settings only name $asked services"
}

step "checking that the services find each other"
reach

databases="postgres:5432"
$search && databases="postgres:5432 opensearch:9200"
for database in $databases; do
	network=${project}_data
	[[ $database != opensearch:* ]] || network=${project}_search
	probe "$network" "${database%:*}" "${database#*:}" || fail "$database doesn't answer on its own network"
	! probe host "${database%:*}" "${database#*:}" || fail "$database answers a process in the host's network"
done
if $search; then
	step "checking that enrollment can't reach OpenSearch"
	! docker run --rm --network "container:$(id_of enrollment)" --label "com.docker.compose.project=$project" "$nats_image" \
		nc -z -w 2 "$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(id_of opensearch)")" 9200 ||
		fail "OpenSearch answers the process that strangers can talk to"
fi

step "checking that the process with the keys of the message bus has no way out"
routes=$(docker run --rm --network "container:$(id_of nats-auth)" --label "com.docker.compose.project=$project" "$nats_image" ip route)
[[ -n $routes && $routes != *default* ]] || fail "nats-auth has a way to other networks: $routes"

step "checking what the login of enrollment can do"
login=$(<"$work/secrets/enrollment_db_url")
as_enrollment() { compose exec -T postgres psql "${login/@postgres:/@127.0.0.1:}" -tAc "$1"; }
[[ $(as_enrollment "SELECT count(*) FROM enrolled_eye('x')") == 0 ]] || fail "it can't look up an eye"
! as_enrollment "SELECT FROM eyes" 2>/dev/null || fail "it can read tables"

step "checking that nobody but vulndata can write the public data, and that it fetches nothing"
[[ $(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(id_of vulndata)") == *PANOPTES_VULNDATA_FETCH=off* ]] || fail "it would fetch data from the internet"
may_write() {
	local login
	login=$(<"$work/secrets/$1")
	compose exec -T postgres psql "${login/@postgres:/@127.0.0.1:}" -tAc "SELECT has_table_privilege('vuln_cves', 'INSERT')"
}
[[ $(may_write vulndata_db_url) == t && $(may_write db_url) == f ]] || fail "the wrong logins can write vulnerability data"

if $search; then
	step "checking that the indexer has made its index"
	for ((tries = 0; ; tries++)); do
		compose exec -T opensearch curl -fsS -o /dev/null http://127.0.0.1:9200/hosts 2>/dev/null && break
		((tries < 60)) || fail "OpenSearch has no index called hosts"
		sleep 1
	done
fi

# clean_stop: stops everything, and checks how each one ended.
clean_stop() {
	local service container code oom
	compose stop
	while read -r service container; do
		read -r code oom < <(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}}' "$container")
		# Java exits with 143 after a clean shutdown on SIGTERM.
		[[ $code == 0 || ($service == opensearch && $code == 143) ]] || fail "$service exited with $code"
		[[ $oom == false ]] || fail "$service ran out of memory"
	done < <(containers)
}
# cluster: an ID that Postgres makes up when it creates its data directory.
cluster() {
	compose exec -T postgres psql -U panoptes_owner -d panoptes -tAc 'SELECT system_identifier FROM pg_control_system()'
}

# account: the ID of the account on the message bus, which every JWT names.
account() { compose cp nats-auth:/var/lib/panoptes/issuer/account - | tar -xO; }

step "stopping, and starting new containers with the same data"
before="$(cluster) $(account)"
clean_stop
compose down
compose up --detach --wait --wait-timeout 300
after="$(cluster) $(account)"
[[ $before == [0-9]*" A"* && $before == "$after" ]] || fail "the volumes had '$before', and now '$after'"

# anew NETWORK...: has Compose make these anew under the same containers, as when somebody changes their settings.
anew() {
	local before
	before=$(containers | sort)
	{
		echo "networks:"
		printf '  %s: {labels: {anew: "yes"}}\n' "$@"
	} >"$work/anew.yaml"
	compose --file "$work/anew.yaml" up --detach --wait --wait-timeout 300
	[[ $(docker network inspect -f '{{index .Labels "anew"}}' "${project}_$1") == yes ]] || fail "the network $1 is still the same"
	[[ $(containers | sort) == "$before" ]] || fail "the containers are new too, so this shows nothing"
	reach "after Compose has made these networks anew: $*"
}

step "making the network of the message bus anew"
anew bus # without it, everything but nats-auth works, and says that it's healthy

step "making the other networks anew"
mapfile -t others < <(compose config --networks | grep -vx bus)
anew "${others[@]}"

step "stopping"
clean_stop
