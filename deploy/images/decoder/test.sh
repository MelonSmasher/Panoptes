#!/usr/bin/env bash
# Has the real decoder read pictures, in the container that it runs in. Run it from the top of the
# repository. Everything that it makes is gone afterwards.
set -euo pipefail
cd "$(dirname "$0")/../../.."
name=panoptes-decoder-test-$$
go_image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' deploy/images/decoder/Dockerfile)
work=$(mktemp -d)
doing="starting"
running=""
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM
	[[ -z $running ]] || kill "$running" 2>/dev/null || true
	docker rm -f "$name-decoder" "$name-test" "$name-build" >/dev/null 2>&1 || true
	# Or else a build that's still underway could leave its image behind.
	[[ -z $running ]] || wait "$running" 2>/dev/null || true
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
bg docker buildx build --quiet --load -f deploy/images/decoder/Dockerfile -t "$name" . >/dev/null
doing="building the test"
bg docker run --rm --name "$name-build" -v "$PWD:/src:ro" -v "$work:/out" -v panoptes-browser-test-cache:/cache -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
	-e CGO_ENABLED=0 -w /src "$go_image" sh -c "go test -c -o /out/test ./internal/screenshot/decoder && chown $(id -u) /out/test"
doing="starting the decoder"
docker volume create --driver local -o type=tmpfs -o device=tmpfs -o o=size=32m,uid=65532,gid=65532,mode=0700,noexec,nosuid,nodev "$name-run" >/dev/null
docker run -d --name "$name-decoder" --network none --init=false --cap-drop ALL --security-opt no-new-privileges --security-opt seccomp=deploy/images/decoder/seccomp.json \
	--read-only --memory 256m --memory-swap 256m --cpus 1 --pids-limit 64 -e PANOPTES_LOG_LEVEL=debug -v "$name-run:/run/panoptes-decoder" "$name" >/dev/null
doing="decoding pictures"
chmod 755 "$work"
bg docker run --rm --name "$name-test" --network none --cap-drop ALL -v "$name-run:/run/panoptes-decoder" -v "$work/test:/test:ro" -v "$PWD/internal/screenshot/decoder/testdata:/testdata:ro" -w / \
	-e PANOPTES_TEST_DECODER=/run/panoptes-decoder --entrypoint /test "$name" -test.v -test.run '^TestRealPictures$' || {
	docker logs "$name-decoder"
	exit 1
}
doing="checking that nothing is left of a picture"
[[ $(docker top "$name-decoder" -o pid,args | tail -n +2 | wc -l) == 1 ]]
doing="looking for complaints about anything but noise"
[[ $(docker logs "$name-decoder" 2>&1 | grep -c "a picture didn't work\"") == 2 ]]
doing="checking its health"
docker exec "$name-decoder" /app healthcheck
