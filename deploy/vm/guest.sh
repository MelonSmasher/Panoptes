#!/bin/bash
# Runs INSIDE the virtme-ng guest, as root, started by run-test.sh. Never run it
# on a host. Talks to run-test.sh only through files in /panoptes/io:
#   binary  name of the test binary in /panoptes/work (written by run-test.sh)
#   args    NUL-separated extra test arguments      (written by run-test.sh)
#   env     NUL-separated NAME=value pairs to export (written by run-test.sh)
#   booted  created here once the guest is up       (read by run-test.sh)
#   exit    the test binary's exit code             (read by run-test.sh)
# stdout and stderr belong to the test binary; this script prints nothing.
set -euo pipefail

io=/panoptes/io
: >"$io/booted"

mapfile -d '' -t args <"$io/args"
mapfile -d '' -t envs <"$io/env"
for kv in "${envs[@]}"; do
    # shellcheck disable=SC2163 # kv is NAME=value; exporting it is the point.
    export "$kv"
done
bin=$(<"$io/binary")

cd /panoptes/work
rc=0
"./$bin" -test.v=test2json -test.paniconexit0 "${args[@]}" || rc=$?
printf '%s\n' "$rc" >"$io/exit"
exit "$rc"
