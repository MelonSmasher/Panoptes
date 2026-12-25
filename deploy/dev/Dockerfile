# syntax=docker/dockerfile:1
# panoptes-dev: the pinned toolchain image. Every build, check and test runs in it.
# Referenced everywhere by digest (deploy/dev/image.lock), never by tag.
# Bumping any version here is a tooling-lane change that also updates image.lock.

FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS node

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS gotools
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-trimpath
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod <<SH
set -eu
export GOBIN=/out
go install github.com/bufbuild/buf/cmd/buf@v1.76.0
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install connectrpc.com/connect/cmd/protoc-gen-connect-go@v1.21.1
go install gotest.tools/gotestsum@v1.13.0
go install github.com/go-task/task/v3/cmd/task@v3.55.0
go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
go install github.com/mikefarah/yq/v4@v4.55.1
SH

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
RUN <<SH
set -eu
apt-get update
apt-get install -y --no-install-recommends iproute2 nftables jq
rm -rf /var/lib/apt/lists/*
SH
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN <<SH
set -eu
ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm
ln -s ../lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
npm install --global --no-fund --no-audit pnpm@12.30.1 @bufbuild/protoc-gen-es@2.17.0
npm cache clean --force
SH
COPY --from=gotools /out/ /usr/local/bin/

# Containers run as the host user's UID and GID, which has no passwd entry here.
# HOME and every cache point at the shared volumes mounted under /cache.
ENV GOTOOLCHAIN=local \
    GOFLAGS="-trimpath -buildvcs=false" \
    GOCACHE=/cache/go-build \
    GOMODCACHE=/cache/go-mod \
    GOLANGCI_LINT_CACHE=/cache/golangci-lint \
    pnpm_config_store_dir=/cache/pnpm-store \
    pnpm_config_package_import_method=copy \
    pnpm_config_update_notifier=false \
    npm_config_update_notifier=false \
    COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    HOME=/tmp/home \
    TASK_TEMP_DIR=/tmp/task
RUN mkdir -p /cache /tmp/home && chmod 1777 /cache /tmp/home
WORKDIR /src
LABEL org.opencontainers.image.title="panoptes-dev"
