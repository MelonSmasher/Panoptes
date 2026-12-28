# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The production image of one program under cmd/: a static binary on a base with no shell
# and no package manager, running as a user with no privileges. CMD picks the program, so a
# new one needs nothing here. docker-bake.hcl next to this file passes the arguments, and
# picks the target: "program", "panoptes" (which has the web UI too), "eye-host" or "eye-host-image".
# The bases are pinned by digest. Update a digest together with its tag.
# Go's cache has a name of its own, so that the development tools can trim it (promote tend)
# without touching what other projects keep in the same builder.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
# File capabilities for the binary, such as cap_net_raw=ep. A process that isn't root only
# gets the capabilities its container has if its binary asks for them.
ARG FILE_CAPS=
RUN <<SH
set -eu
[ -n "$FILE_CAPS" ] || exit 0
apt-get update
apt-get install -y --no-install-recommends libcap2-bin
rm -rf /var/lib/apt/lists/*
SH
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS="-trimpath -buildvcs=false -mod=readonly"
WORKDIR /src
ARG CMD
# What the program says it is, and its commit.
ARG RELEASE=
ARG REVISION=
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=panoptes-go-build,target=/root/.cache/go-build <<SH
set -eu
[ -n "$CMD" ] || { echo "set the build argument CMD to a directory under cmd/" >&2; exit 1; }
mkdir -p /out/state
# Volumes of the central services, which start out with their owner too.
[ "$CMD" != panoptes ] || mkdir -m 0700 /out/state/uploads /out/state/blobs /out/state/deletions
go build -ldflags="-s -w -X 'main.version=$RELEASE' -X 'main.revision=$REVISION'" -o /out/app "./cmd/$CMD"
[ -z "$FILE_CAPS" ] || setcap "$FILE_CAPS" /out/app
SH

# The web UI's files. They're the same for every platform.
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS web
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN --mount=type=cache,target=/pnpm-store <<SH
set -eu
# pnpm builds what people's browsers run. Its version alone would be the registry's word, so npm compares it with the checksums that
# pnpm-lock.yaml has for pnpm itself.
mkdir /pnpm
node <<'JS'
const { readFileSync, writeFileSync } = require("node:fs");
const version = require("/src/web/package.json").packageManager.replace(/^pnpm@/, "");
const lock = readFileSync("/src/web/pnpm-lock.yaml", "utf8");
const program = `@pnpm/exe.linux-${process.arch}`;
const packages = { "": { dependencies: { pnpm: version } } };
for (const name of ["pnpm", program]) {
  const at = lock.split("\n").findIndex((line) => line.replaceAll("'", "") === `  ${name}@${version}:`);
  const integrity = at < 0 ? undefined : lock.split("\n")[at + 1].match(/integrity: (sha512-[A-Za-z0-9+/=]+)/)?.[1];
  if (!integrity) throw new Error(`pnpm-lock.yaml has no checksum for ${name}@${version}`);
  packages[`node_modules/${name}`] = { version, integrity, resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz` };
}
Object.assign(packages["node_modules/pnpm"], { hasInstallScript: true, bin: { pnpm: "pnpm" }, optionalDependencies: { [program]: version } });
writeFileSync("/pnpm/package.json", JSON.stringify({ private: true, dependencies: { pnpm: version } }));
writeFileSync("/pnpm/package-lock.json", JSON.stringify({ lockfileVersion: 3, requires: true, packages }));
JS
npm ci --prefix /pnpm --no-fund --no-audit
ln -s /pnpm/node_modules/.bin/pnpm /usr/local/bin/pnpm
pnpm install --frozen-lockfile --store-dir /pnpm-store
SH
COPY web ./
ARG VITE_SOURCE_URL
RUN pnpm build

# What an eye's host needs outside of containers: hostguard, its installer, and the Compose files
# of the eye and of a worker next to it. Nothing runs from this; its files are copied out.
FROM scratch AS eye-host
COPY LICENSE /
COPY --from=build /out/app /panoptes-hostguard
COPY deploy/install/install.sh deploy/install/panoptes-hostguard.service deploy/install/hostguard.example.toml /
COPY deploy/compose/eye.yaml deploy/compose/enrichment.yaml /
COPY deploy/compose/seccomp /seccomp
COPY deploy/images/chromium/apparmor-panoptes-browser /

# The same for the registry. In a directory, or `docker cp` would bring along what Docker puts into every container.
FROM scratch AS eye-host-image
COPY --from=eye-host / /eye-host

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS program
COPY LICENSE /usr/share/doc/panoptes/
COPY --from=build /out/app /app
# A named volume mounted here starts out with this owner, so the program can write to it.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/state /var/lib/panoptes
USER 65532:65532
ENTRYPOINT ["/app"]

FROM program AS panoptes
COPY --from=web /src/web/dist /web
ENV PANOPTES_WEB_DIR=/web
