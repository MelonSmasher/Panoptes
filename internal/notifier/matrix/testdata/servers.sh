#!/usr/bin/env bash
# Starts throwaway servers for the tests of this package: a homeserver (Synapse) and a mail server
# (Mailpit), on the network that the dev containers are on. Then it says how to run the tests.
# Everything in the servers is gone once they stop.
#
#   servers.sh          start them, or start them anew
#   servers.sh stop     remove them
#
# It runs on the host, because the dev containers have no Docker.
set -euo pipefail

synapse=matrixdotorg/synapse@sha256:51cd87504ab4e6816d5587f2c75f5a3f7da3af348fa74feaf5003c01906e0d2e
mailpit=axllent/mailpit@sha256:1f1a10999bb1ff72519f4d2693b1e08d878dd90f3beeb6abb5ecf1889f960721
homeserver=panoptes-notifier-synapse
mail=panoptes-notifier-mail
network=${PANOPTES_TEST_NETWORK:-panoptes-test}
secret=only-for-tests

docker rm -f "$homeserver" "$mail" >/dev/null 2>&1 || true
[[ ${1:-start} == start ]] || exit 0

# The mail server insists on TLS, and on a password.
certs=$(mktemp -d)
trap 'rm -rf -- "$certs"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=$mail" \
	-addext "subjectAltName=DNS:$mail" -keyout "$certs/key.pem" -out "$certs/cert.pem" 2>/dev/null
echo "panoptes:$secret" >"$certs/passwords"
chmod 0755 "$certs" && chmod 0644 "$certs"/*
docker create --name "$mail" --network "$network" "$mailpit" --smtp-require-tls \
	--smtp-tls-cert /certs/cert.pem --smtp-tls-key /certs/key.pem --smtp-auth-file /certs/passwords >/dev/null
docker cp -q "$certs" "$mail:/certs"
docker start "$mail" >/dev/null

docker run -d --name "$homeserver" --network "$network" --tmpfs /data:size=512m \
	--entrypoint bash "$synapse" -c "
		set -e
		SYNAPSE_SERVER_NAME=matrix.test SYNAPSE_REPORT_STATS=no /start.py generate
		cat >>/data/homeserver.yaml <<YAML

registration_shared_secret: $secret
# It talks to no other server.
trusted_key_servers: []
federation_domain_whitelist: []
rc_message: {per_second: 10000, burst_count: 10000}
rc_registration: {per_second: 10000, burst_count: 10000}
rc_login:
  address: {per_second: 10000, burst_count: 10000}
  account: {per_second: 10000, burst_count: 10000}
rc_joins:
  local: {per_second: 10000, burst_count: 10000}
rc_invites:
  per_room: {per_second: 10000, burst_count: 10000}
  per_user: {per_second: 10000, burst_count: 10000}
rc_key_requests: {per_second: 10000, burst_count: 10000}
YAML
		exec /start.py" >/dev/null
for _ in {1..60}; do
	if docker exec "$homeserver" curl -fsS http://localhost:8008/health >/dev/null 2>&1; then
		echo "Run the tests with:"
		echo "  ws exec -- env PANOPTES_TEST_MATRIX=http://$homeserver:8008 PANOPTES_TEST_MATRIX_SECRET=$secret PANOPTES_TEST_MAIL=$mail \\"
		echo "    go test -tags integration -run TestIntegrationMatrix ./internal/notifier/matrix"
		exit 0
	fi
	sleep 1
done
docker logs "$homeserver" | tail -n 30 >&2
echo "the homeserver didn't start" >&2
exit 1
