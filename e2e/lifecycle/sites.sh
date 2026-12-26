#!/usr/bin/env bash
# Has two sites with a worker each, and no worker that's for everything, and makes sure that neither worker ever connects to
# what's at the other site: in ordinary scans and in those that somebody asks for, while one of the workers is away for
# longer than others would wait, and after the central services were.
#
#   PANOPTES_E2E_RUN='^(TestNewInstallation|TestDevicesAreFound)$' PANOPTES_E2E_THEN=$PWD/e2e/lifecycle/sites.sh tools/e2e/run.sh . /tmp/e2e
#
# e2e/sites_test.go has the tests, and says how the hours pass.
. "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

# run.sh gives the stack a block of 8 networks, and the stack takes them all. So the mill's is from another block that nobody has right now, found
# the way that run.sh finds its own.
used=$(docker network ls -q --filter name=panoptes-e2e- | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{println .Subnet}}{{end}}' 2>/dev/null || true)
used+=$(ip -4 route show 2>/dev/null || true)
for ((try = 0; try < 512; try++)); do
	n=$((($$ + try) % 511 + 1))
	E2E_MILL=198.$((18 + n / 256)).$((n % 256)).0/27
	[[ $used == *"${E2E_MILL%0/27}"* ]] || break
done
export E2E_MILL
export COMPOSE_FILE=$COMPOSE_FILE:$E2E_TREE/e2e/lifecycle/sites.yaml
mill=(decoy both mill-both mill-nas mill-decoy mill-eye-host mill-scanner)
# What they said, also if this fails.
keep_logs() { for one in "${mill[@]}" mill-eye mill-worker; do compose --profile late logs --no-color --no-log-prefix --timestamps "$one" >"$E2E_OUT/$one.log" 2>&1 || true; done; }
trap keep_logs EXIT

step "building the mill"
compose --profile late up --detach --no-deps scanner
# It shares the network of the scanner that was there before.
compose --profile late up --detach --no-deps --force-recreate worker
lifecycle sitesbefore # what's excluded has to be so before it's there
compose --profile late up --detach --no-deps --wait "${mill[@]}"
compose --profile late up --detach --no-deps mill-eye mill-worker
lifecycle sitesbegin

step "the mill's worker is away"
compose --profile late stop mill-worker
lifecycle sitesaway
step "it's back"
compose --profile late start mill-worker
lifecycle sitesback

step "the central services are away, and the lab's worker is back first"
compose --profile late stop panoptes enrollment mill-worker
lifecycle siteshour
compose up --detach --no-deps --wait enrollment panoptes
lifecycle sitesalone
step "the mill's worker is back too"
compose --profile late start mill-worker
lifecycle sitesback

step "making sure that the decoys would have noticed"
compose --profile late stop mill-worker
lifecycle sitesnoticed
