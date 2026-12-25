#!/usr/bin/env bash
# Opens hostile pages in the real browser, in the container that it runs in, and checks that they
# reach nothing. Then it takes the browser's sandbox away, and checks that there are no pictures.
# Run it from the top of the repository. Everything that it makes is gone afterwards.
set -euo pipefail
cd "$(dirname "$0")/../../.."
name=panoptes-browser-test-$$
go_image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' deploy/images/chromium/Dockerfile)
work=$(mktemp -d)
doing="starting"
running=""
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM
	[[ -z $running ]] || kill "$running" 2>/dev/null || true
	docker rm -f "$name-browser" "$name-test" "$name-build" >/dev/null 2>&1 || true
	# Or else a build that's still underway could leave its image behind.
	[[ -z $running ]] || wait "$running" 2>/dev/null || true
	docker network rm "$name-device" "$name-other" >/dev/null 2>&1 || true
	docker volume rm "$name-run" >/dev/null 2>&1 || true
	docker image rm "$name" >/dev/null 2>&1 || true
	rm -rf "$work"
	case $rc in
	0) ;;
	130 | 143) echo "stopped while $doing" >&2 ;;
	*) echo "error: failed while $doing" >&2 ;;
	esac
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

doing="building the image"
bg docker buildx build --quiet --load -f deploy/images/chromium/Dockerfile -t "$name" . >/dev/null
doing="building the test"
bg docker run --rm --name "$name-build" -v "$PWD:/src:ro" -v "$work:/out" -v panoptes-browser-test-cache:/cache -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
	-e CGO_ENABLED=0 -w /src "$go_image" sh -c "go test -c -o /out/test ./internal/screenshot && chown $(id -u) /out/test"
doing="setting up the networks"
# Docker's own pools run out on a busy host. 198.18.0.0/15 is for benchmarks, so nothing real is there,
# and Docker refuses what another network has.
for ((try = 0; ; try++)); do
	block=198.$((18 + RANDOM % 2)).$((1 + RANDOM % 255)) # not 198.18.0, which is for installations
	if problem=$(docker network create --internal --subnet "$block.0/28" "$name-device" 2>&1); then
		problem=$(docker network create --internal --subnet "$block.16/28" "$name-other" 2>&1) && break
		docker network rm "$name-device" >/dev/null
	fi
	((try < 20)) || { echo "$problem" >&2; exit 1; }
done
docker volume create "$name-run" >/dev/null

browser() { # seccomp options
	docker rm -f "$name-browser" >/dev/null 2>&1 || true
	docker run -d --name "$name-browser" --network none --cap-drop ALL --security-opt no-new-privileges "$@" --read-only \
		--tmpfs /tmp:size=512m,uid=65532,mode=700,noexec,nosuid,nodev --shm-size 256m --memory 1g --memory-swap 1g --cpus 2 --pids-limit 256 --init=false \
		-e PANOPTES_LOG_LEVEL=debug -v "$name-run:/run/panoptes-browser:ro" "$name" >/dev/null
}
run() { # environment
	docker rm -f "$name-test" >/dev/null 2>&1 || true
	docker create --name "$name-test" --network "$name-device" --user 65532:65532 --cap-drop ALL --sysctl net.ipv4.ip_unprivileged_port_start=0 \
		-v "$name-run:/run/panoptes-browser" -v "$work/test:/test:ro" -e PANOPTES_TEST_BROWSER=/run/panoptes-browser "$@" --entrypoint sh "$name" \
		-c 'export PANOPTES_TEST_DEVICE=$(hostname -I | cut -d" " -f1) PANOPTES_TEST_OTHER=$(hostname -I | cut -d" " -f2); exec /test -test.v -test.run "^TestHostilePages$" -test.timeout 10m' >/dev/null
	docker network connect "$name-other" "$name-test"
	bg docker start -a "$name-test"
}

doing="opening hostile pages"
browser --security-opt "seccomp=deploy/images/chromium/seccomp.json"
run || { docker logs --tail 40 "$name-browser"; exit 1; }
doing="making sure that the service worker was stopped, and didn't just stay away"
[[ $(docker logs "$name-browser" 2>&1) == *'"a part of the page may not go on","kind":"service_worker"'* ]]
doing="looking for what the pages left behind"
left=$(docker exec "$name-browser" find /tmp /dev/shm -mindepth 1)
[[ -z $left ]] || { echo "$left" >&2; exit 1; }
doing="making sure that there are no pictures without a sandbox"
echo "== without what the sandbox needs"
browser # Docker's own profile doesn't allow user namespaces
run -e PANOPTES_TEST_PROBLEM=sandbox
