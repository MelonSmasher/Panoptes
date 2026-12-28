# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The container that decodes H.264 and H.265, for pictures of cameras. Panoptes doesn't ship it: whoever wants it builds it,
# from the top of the repository, and again after each upgrade:
#
#   docker build --pull --no-cache -f deploy/images/decoder/Dockerfile -t panoptes-decoder .
#
# docs/decisions/20261223-screenshots-cameras.md says why. It's an ffmpeg from Debian's source that can do nothing else: no
# network, no other formats, and only what's under the LGPL. It has to run without a network and without capabilities, with
# seccomp.json next to this file. deploy/compose/enrichment.yaml does all of that.

FROM golang:1.27.5-trixie@sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50 AS build
ENV CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=local GOFLAGS="-trimpath -buildvcs=false -mod=readonly"
WORKDIR /src
RUN --mount=type=bind,target=/src \
    --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,id=panoptes-go-build,target=/root/.cache/go-build \
    mkdir -p /out/run && go build -ldflags="-s -w" -o /out/app ./cmd/panoptes-decoder

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS ffmpeg
RUN <<SH
set -eu
printf 'deb-src http://deb.debian.org/debian trixie main\ndeb-src http://deb.debian.org/debian-security trixie-security main\n' >/etc/apt/sources.list.d/source.list
apt-get update
apt-get install -y --no-install-recommends dpkg-dev gcc libc6-dev make nasm
mkdir /ffmpeg-source /out
cd /ffmpeg-source
# apt checks Debian's signature. Its newest version has the fixes for known vulnerabilities.
apt-get source ffmpeg
cd ffmpeg-*/
./configure --disable-everything --disable-autodetect --disable-network --disable-doc --disable-debug --disable-ffplay --disable-ffprobe \
	--disable-avdevice --disable-swresample --disable-shared --enable-static --extra-ldflags=-static \
	--enable-decoder=h264,hevc --enable-parser=h264,hevc --enable-demuxer=h264,hevc \
	--enable-encoder=ppm --enable-muxer=image2pipe --enable-protocol=pipe --enable-filter=scale,format,null | tee /out/configured
grep -q '^License: LGPL version 2.1 or later' /out/configured
make -j"$(nproc)" ffmpeg
strip -o /out/ffmpeg ffmpeg
cp COPYING.LGPLv2.1 LICENSE.md /out/
SH

FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS image
RUN <<SH
set -eu
apt-get update
apt-get upgrade -y
rm -rf /var/lib/apt/lists/* /var/cache/apt /var/log/*
find / -xdev -perm /6000 -type f -exec chmod a-s {} +
SH
COPY --from=ffmpeg /out/ffmpeg /ffmpeg
COPY --from=ffmpeg /out/configured /out/COPYING.LGPLv2.1 /out/LICENSE.md /usr/share/doc/ffmpeg/
LABEL org.opencontainers.image.licenses="AGPL-3.0-only"
COPY LICENSE /usr/share/doc/panoptes/
COPY --from=build /out/app /app
# A named volume mounted here starts out with this owner.
COPY --from=build --chown=65532:65532 --chmod=0700 /out/run /run/panoptes-decoder
USER 65532:65532
ENTRYPOINT ["/app"]
CMD ["run"]
