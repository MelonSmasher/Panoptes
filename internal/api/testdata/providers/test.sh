#!/usr/bin/env bash
# Has people sign in through real providers of single sign-on, Keycloak and Dex, each in a container of
# its own on a network that reaches nothing else. Everything that it makes is gone afterwards.
#
#   RUN=TestSomethingElse test.sh    another test that needs them
#   PANOPTES_TEST_CACHE=name test.sh    another volume for what Go has built, if the usual one is somebody else's
set -euo pipefail
cd "$(dirname "$0")/../../../.."
name=panoptes-providers-test-$$
network=$name
keycloak=quay.io/keycloak/keycloak@sha256:2fb894a2f22d48cecaf538fa7c552e6cbd8958dbd4f39f5c2718fbdf37778b17
dex=ghcr.io/dexidp/dex@sha256:64705b8cb0836ba100ba30a7d75266dc0a76a63d784ab1f2374761a2ce994c3d
tools=httpd@sha256:5f1037c652aeef1cba075073b478cccb3427c3926acf939f838f3eba33425b34 # for a password's hash, and to ask whether they're ready
postgres=$(sed -n 's/^ *image: \(postgres:[^ ]*\).*/\1/p' deploy/dev/compose.services.yaml | head -n 1)
go_image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' deploy/images/ocr/Dockerfile)
return=https://panoptes.example.com/api/v1/sign-on/return
page=$return/from-the-page # the one of a provider that's set up on the page
work=$(mktemp -d)
doing="starting"
running=""
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM
	[[ -z $running ]] || kill "$running" 2>/dev/null || true
	docker rm -fv "$name-keycloak" "$name-dex" "$name-postgres" "$name-test" "$name-build" >/dev/null 2>&1 || true
	[[ -z $running ]] || wait "$running" 2>/dev/null || true
	docker network rm "$network" >/dev/null 2>&1 || true
	rm -rf -- "$work"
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

doing="building the test"
mkdir "$work/out" "$work/files"
bg docker run --rm --name "$name-build" -v "$PWD:/src:ro" -v "$work/out:/out" -v "${PANOPTES_TEST_CACHE:-panoptes-browser-test-cache}:/cache" -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
	-e CGO_ENABLED=0 -w /src "$go_image" sh -c "go test -c -tags integration -o /out/test ./internal/api && chown $(id -u) /out/test"

doing="starting the providers"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj /CN=providers \
	-addext "subjectAltName=DNS:keycloak,DNS:dex" -keyout "$work/files/key.pem" -out "$work/files/cert.pem" 2>/dev/null

# Two people, and only one of them has a confirmed address.
cat >"$work/files/acme-realm.json" <<JSON
{
  "realm": "acme", "enabled": true, "sslRequired": "all",
  "clients": [{
    "clientId": "panoptes", "secret": "only-for-tests", "publicClient": false, "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
    "redirectUris": ["$return", "$page"], "attributes": {"pkce.code.challenge.method": "S256"},
    "protocolMappers": [{"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
      "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "false", "userinfo.token.claim": "false"}}]
  }],
  "groups": [{"name": "it-admins"}, {"name": "staff"}],
  "users": [
    {"username": "sam", "enabled": true, "groups": ["/it-admins", "/staff"], "email": "sam@example.com", "emailVerified": true, "firstName": "Sam", "lastName": "Doe",
      "credentials": [{"type": "password", "value": "only-for-tests", "temporary": false}]},
    {"username": "robin", "enabled": true, "email": "robin@example.com", "emailVerified": false, "firstName": "Robin", "lastName": "Doe",
      "credentials": [{"type": "password", "value": "only-for-tests", "temporary": false}]}
  ]
}
JSON
hash=$(docker run --rm --network none "$tools" htpasswd -bnBC 10 x only-for-tests | cut -d: -f2 | tr -d '\r\n' | sed 's/^\$2y/$2a/')
cat >"$work/files/dex.yaml" <<YAML
issuer: https://dex:5556/dex
storage: {type: memory}
web: {https: 0.0.0.0:5556, tlsCert: /files/cert.pem, tlsKey: /files/key.pem}
oauth2: {skipApprovalScreen: true}
staticClients:
  - {id: panoptes, name: Panoptes, secret: only-for-tests, redirectURIs: ["$return", "$page"]}
enablePasswordDB: true
staticPasswords:
  - {email: sam@example.com, username: sam, userID: "1", hash: '$hash'}
  - {email: robin@example.com, username: robin, userID: "2", hash: '$hash'}
YAML
chmod 0755 "$work" "$work/files" "$work/out" && chmod 0644 "$work"/files/*

# Docker would take a range that may be a real network's. 198.18.0.0/15 is for benchmarks, so nothing real is there,
# and Docker refuses what another network has.
for ((try = 0; ; try++)); do
	problem=$(docker network create --internal --subnet "198.19.$((RANDOM % 256)).$((RANDOM % 16 * 16))/28" "$network" 2>&1) && break
	((try < 20)) || { echo "$problem" >&2; exit 1; }
done
docker run -d --name "$name-postgres" --network "$network" --network-alias postgres --memory 1g --tmpfs /var/lib/postgresql:size=1g -e POSTGRES_PASSWORD=only-for-tests \
	"$postgres" postgres -c fsync=off >/dev/null
docker run -d --name "$name-keycloak" --network "$network" --network-alias keycloak --memory 1500m -v "$work/files:/files:ro" \
	-v "$work/files/acme-realm.json:/opt/keycloak/data/import/acme-realm.json:ro" "$keycloak" start-dev --import-realm --hostname https://keycloak:8443 \
	--https-certificate-file /files/cert.pem --https-certificate-key-file /files/key.pem >/dev/null
docker run -d --name "$name-dex" --network "$network" --network-alias dex --memory 200m -v "$work/files:/files:ro" "$dex" dex serve /files/dex.yaml >/dev/null

doing="waiting for the providers"
# shellcheck disable=SC2016 # the shell in the container is to expand it
if ! bg docker run --rm --name "$name-test" --network "$network" --entrypoint sh "$tools" -c 'for i in $(seq 150); do
	wget -q --no-check-certificate -O /dev/null https://keycloak:8443/realms/acme/.well-known/openid-configuration 2>/dev/null &&
		wget -q --no-check-certificate -O /dev/null https://dex:5556/dex/.well-known/openid-configuration 2>/dev/null && exit 0
	sleep 2
done
exit 1' || ! docker exec "$name-postgres" pg_isready -q -h 127.0.0.1 -U postgres; then
	for c in keycloak dex postgres; do docker logs --tail 30 "$name-$c" 2>&1; done
	exit 1
fi

doing="signing in"
# Some things that only tests may do look whether the program is called like one.
test=${RUN:-TestIntegrationRealProviders} rc=0
bg docker run --rm --name "$name-test" --network "$network" --cap-drop ALL --user 65532:65532 --tmpfs /tmp -v "$work/out/test:/api.test:ro" \
	-e PANOPTES_TEST_PG="postgres://postgres:only-for-tests@postgres:5432/postgres?sslmode=disable" \
	-e PANOPTES_TEST_OIDC=https://keycloak:8443/realms/acme,https://dex:5556/dex -e PANOPTES_TEST_OIDC_CA="$(<"$work/files/cert.pem")" \
	--entrypoint /api.test "$go_image" -test.v -test.run "^$test\$" -test.timeout 5m >"$work/log" 2>&1 || rc=$?
cat "$work/log"
((rc == 0)) || exit "$rc"
# One that's gone, or that skips itself, ends well too.
grep -q "^--- PASS: $test " "$work/log" || { echo "error: $test didn't run" >&2; exit 1; }
