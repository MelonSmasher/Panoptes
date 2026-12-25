# shellcheck shell=bash
# For the scripts in here, which source it. tools/e2e/run.sh runs one of them on the host, with
# the whole stack up and its ordinary tests passed:
#
#   PANOPTES_E2E_THEN=e2e/lifecycle/restore.sh tools/e2e/run.sh . /tmp/e2e
#
# It sets these, and the settings of Docker Compose that make it work on that stack:
#   E2E_TREE   the source that the stack is from
#   E2E_STACK  the directory of its .env and secrets/
#   E2E_OUT    where the logs go
set -euo pipefail

compose() { docker compose --progress quiet --env-file "$E2E_STACK/.env" "$@"; }

# lifecycle before|meanwhile|after: runs that test of e2e/lifecycle_test.go.
lifecycle() {
	compose --profile test run --rm --no-deps --no-TTY --env "E2E_LIFECYCLE=$1" test \
		e2e.test -test.v -test.timeout 12m -test.run "^Test${1^}\$" 2>&1 | tee "$E2E_OUT/$1.log"
}

# healthy WHEN: the installation itself says that nothing's wrong with it. The channel for alerts leads
# nowhere once a test is over.
healthy() {
	compose exec --no-TTY panoptes /app doctor >"$E2E_OUT/doctor-$1.log" 2>&1 || true
	grep -q '^ok ' "$E2E_OUT/doctor-$1.log" || { cat "$E2E_OUT/doctor-$1.log" >&2 && return 1; }
	! grep '^PROBLEM' "$E2E_OUT/doctor-$1.log" | grep -v '^PROBLEM *alerts ' >&2
}

step() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
