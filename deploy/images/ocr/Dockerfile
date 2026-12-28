# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The container that reads the text in pictures: Debian's Tesseract with English, and the program
# that starts it for one picture at a time. Build it from the top of the repository. It has to run
# without a network and without capabilities, with seccomp.json next to this file.
# deploy/compose/enrichment.yaml does all of that.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS="-trimpath -buildvcs=false -mod=readonly"
WORKDIR /src
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=panoptes-go-build,target=/root/.cache/go-build \
    mkdir -p /out/run && go build -ldflags="-s -w" -o /out/app ./cmd/panoptes-ocr

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS image
# Changes with every release, so that the packages are looked for again.
ARG PACKAGES_AS_OF=
RUN <<SH
set -eu
echo "packages as of ${PACKAGES_AS_OF:-now}"
apt-get update
apt-get upgrade -y
apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-eng
rm -rf /var/lib/apt/lists/* /var/cache/apt /var/log/*
find / -xdev -perm /6000 -type f -exec chmod a-s {} +
SH
COPY LICENSE /usr/share/doc/panoptes/
COPY --from=build /out/app /app
# A named volume mounted here starts out with this owner.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/run /run/panoptes-ocr
USER 65532:65532
ENTRYPOINT ["/app"]
CMD ["run"]
