# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The container that web pages are opened in: Debian's Chromium without a user interface, and the
# program that asks the worker for work. Build it from the top of the repository. It has to run
# without a network, without capabilities, and with seccomp.json next to this file, which is what
# lets Chromium's own sandbox start. deploy/compose/enrichment.yaml does all of that.
#
# Chromium comes from Debian's security updates, so a build always has the newest one.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS="-trimpath -buildvcs=false -mod=readonly"
WORKDIR /src
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=panoptes-go-build,target=/root/.cache/go-build \
    mkdir -p /out/run && go build -ldflags="-s -w" -o /out/app ./cmd/panoptes-browser

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS image
# Changes with every release, so that the packages are looked for again.
ARG PACKAGES_AS_OF=
RUN <<SH
set -eu
echo "packages as of ${PACKAGES_AS_OF:-now}"
apt-get update
apt-get upgrade -y
apt-get install -y --no-install-recommends chromium-headless-shell fonts-liberation fonts-dejavu-core
rm -rf /var/lib/apt/lists/* /var/cache/apt /var/log/*
# Nothing in here needs more privileges than its user has.
find / -xdev -perm /6000 -type f -exec chmod a-s {} +
SH
COPY LICENSE /usr/share/doc/panoptes/
COPY --from=build /out/app /app
# A named volume mounted here starts out with this owner. It's the worker that writes to it.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/run /run/panoptes-browser
USER 65532:65532
ENTRYPOINT ["/app"]
CMD ["run"]
