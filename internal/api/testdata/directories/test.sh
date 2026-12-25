#!/usr/bin/env bash
# Asks real directories: Samba as an Active Directory domain, and OpenLDAP, each in a container of its own on a
# network that reaches nothing else. Everything that it makes is gone afterwards.
#
#   test.sh BINARY    with the tests of internal/api/directory built already, with -tags integration
#   PANOPTES_TEST_CACHE=name test.sh    another volume for what Go has built, if the usual one is somebody else's
set -euo pipefail
cd "$(dirname "$0")/../../../.."
name=panoptes-directories-test-$$
image=$name # one of its own, so that two who run this don't take each other's
work=$(mktemp -d)
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM
	((rc == 0)) || for c in samba openldap; do docker logs --tail 25 "$name-$c" 2>&1 | sed "s/^/$c: /" >&2 || true; done
	docker rm -fv "$name-samba" "$name-openldap" "$name-test" "$name-build" >/dev/null 2>&1 || true
	docker network rm "$name" >/dev/null 2>&1 || true
	docker image rm "$image" >/dev/null 2>&1 || true
	rm -rf -- "$work"
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ -n ${1:-} ]]; then
	cp -- "$1" "$work/test"
else
	go_image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' deploy/images/ocr/Dockerfile)
	docker run --rm --name "$name-build" -v "$PWD:/src:ro" -v "$work:/out" -v "${PANOPTES_TEST_CACHE:-panoptes-browser-test-cache}:/cache" -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
		-e CGO_ENABLED=0 -w /src "$go_image" sh -c "go test -c -tags integration -o /out/test ./internal/api/directory && chown $(id -u) /out/test"
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=directories -addext "subjectAltName=DNS:samba,DNS:openldap" \
	-keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
chmod 0755 "$work" "$work/test" && chmod 0644 "$work"/*.pem
docker build --quiet --tag "$image" internal/api/testdata/directories >/dev/null
for ((try = 0; ; try++)); do
	problem=$(docker network create --internal --subnet "198.19.$((RANDOM % 256)).$((RANDOM % 16 * 16))/28" "$name" 2>&1) && break
	((try < 20)) || { echo "$problem" >&2; exit 1; }
done
docker run -d --name "$name-samba" --hostname samba --network "$name" --network-alias samba --memory 600m -v "$work:/files:ro" "$image" bash /samba.sh >/dev/null
docker run -d --name "$name-openldap" --network "$name" --network-alias openldap --memory 200m -v "$work:/files:ro" "$image" bash /openldap.sh >/dev/null
# Until both listen. One that has ended won't.
for c in samba openldap; do
	for ((i = 0; i < 90; i++)); do
		docker exec "$name-$c" bash -c ': </dev/tcp/127.0.0.1/636' 2>/dev/null && break
		[[ $(docker inspect --format '{{.State.Running}}' "$name-$c") == true ]] || { echo "error: $c has ended" >&2; exit 1; }
		sleep 1
	done
	((i < 90)) || { echo "error: $c doesn't listen" >&2; exit 1; }
done
docker run --rm --name "$name-test" --network "$name" --cap-drop ALL --user 65532:65532 -v "$work:/files:ro" -e PANOPTES_TEST_DIRECTORIES=/files/cert.pem \
	--entrypoint /files/test "$image" -test.v -test.run '^TestIntegrationRealDirectories$' -test.timeout 3m | tee "$work/log"
# One that's gone, or that skips itself, ends well too.
grep -q '^--- PASS: TestIntegrationRealDirectories ' "$work/log" || { echo "error: the test didn't run" >&2; exit 1; }
