# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Everything that the end-to-end tests add to the stack, in one image: the tests themselves,
# the hosts of the lab, the programs of the eye and the worker to enroll with, and the central
# services' for its commands. The context is the top of the repository. tools/e2e/run.sh builds it.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
RUN <<SH
set -eu
apt-get update
apt-get install -y --no-install-recommends libcap2-bin
rm -rf /var/lib/apt/lists/*
SH
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS="-trimpath -buildvcs=false -mod=readonly"
WORKDIR /src
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=panoptes-go-build,target=/root/.cache/go-build <<SH
set -eu
mkdir -p /out/guard /out/eye-state
# Without what a debugger needs: every run leaves a copy in the builder's cache.
go build -ldflags="-s -w" -o /out/ ./e2e/lab ./cmd/panoptes ./cmd/panoptes-eye ./cmd/panoptes-worker
# Dedicated copy with cap_net_raw=ep for single-eye (nonroot + cap_add NET_RAW), matching deploy/images/Dockerfile.
cp /out/lab /out/single-eye
setcap cap_net_raw=ep /out/single-eye
go test -c -ldflags="-s -w" -tags e2e -o /out/e2e.test ./e2e
SH

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/ /usr/local/bin/
# A named volume mounted here starts out with this directory's owner.
COPY --from=build --chown=0:0 --chmod=0755 /out/guard /var/lib/panoptes-hostguard
COPY --from=build --chown=65532:65532 --chmod=0700 /out/eye-state /var/lib/panoptes
