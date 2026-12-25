#!/usr/bin/env bash
# Has the real text recognizer read a page, in the container that it runs in. Run it from the top
# of the repository. Everything that it makes is gone afterwards.
set -euo pipefail
cd "$(dirname "$0")/../../.."
name=panoptes-ocr-test-$$
go_image=$(sed -n 's/^FROM \(golang:[^ ]*\).*/\1/p' deploy/images/ocr/Dockerfile)
work=$(mktemp -d)
doing="starting"
running=""
cleanup() {
	local rc=$?
	trap - EXIT
	trap '' INT TERM
	[[ -z $running ]] || kill "$running" 2>/dev/null || true
	docker rm -f "$name-ocr" "$name-test" "$name-build" >/dev/null 2>&1 || true
	# Or else a build that's still underway could leave its image behind.
	[[ -z $running ]] || wait "$running" 2>/dev/null || true
	docker volume rm "$name-run" >/dev/null 2>&1 || true
	docker image rm "$name" >/dev/null 2>&1 || true
	rm -rf "$work"
	case $rc in
	0) ;;
	130 | 143) echo "stopped while $doing" >&2 ;;
	*) echo "error: failed while $doing" >&2 ;;
	esac
	exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# bg CMD...: runs a command that a signal to this script can interrupt.
bg() {
	local rc=0
	"$@" &
	running=$!
	wait "$running" || rc=$?
	running=""
	return "$rc"
}

doing="building the image"
bg docker buildx build --quiet --load -f deploy/images/ocr/Dockerfile -t "$name" . >/dev/null
doing="building the test"
bg docker run --rm --name "$name-build" -v "$PWD:/src:ro" -v "$work:/out" -v panoptes-browser-test-cache:/cache -e GOCACHE=/cache/build -e GOMODCACHE=/cache/mod \
	-e CGO_ENABLED=0 -w /src "$go_image" sh -c "go test -c -o /out/test ./internal/screenshot && chown $(id -u) /out/test"
doing="starting the text recognizer"
docker volume create --driver local -o type=tmpfs -o device=tmpfs -o o=size=32m,uid=65532,gid=65532,mode=0700,noexec,nosuid,nodev "$name-run" >/dev/null
limits=(--network none --init=false --cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=deploy/images/ocr/seccomp.json"
	--read-only --memory 1g --memory-swap 1g --cpus 1 --pids-limit 64)
reader() { # more options
	docker rm -f "$name-ocr" >/dev/null 2>&1 || true
	docker run -d --name "$name-ocr" "${limits[@]}" -e PANOPTES_LOG_LEVEL=debug -v "$name-run:/run/panoptes-ocr" "$@" "$name" >/dev/null
}
read_page() {
	bg docker run --rm --name "$name-test" --network none --cap-drop ALL -v "$name-run:/run/panoptes-ocr" -v "$work/test:/test:ro" -v "$PWD/internal/screenshot/testdata/login.png:/login.png:ro" \
		-e PANOPTES_TEST_OCR=/run/panoptes-ocr -e PANOPTES_TEST_PAGE=/login.png --entrypoint /test "$name" -test.v -test.run '^TestReadingAPage$' || {
		docker logs "$name-ocr"
		return 1
	}
}
# alone makes sure that the reader's own program is all that runs in its container.
alone() {
	local all
	all=$(docker top "$name-ocr" -o pid,args | tail -n +2)
	[[ $(wc -l <<<"$all") == 1 ]] || { echo "$all" >&2; return 1; }
}
reader
doing="reading a page"
read_page
alone
doing="checking its health"
docker exec "$name-ocr" /app healthcheck

# 1 of 100 starts used to fail, when it was a Go program that set the limits.
doing="starting it many times"
printf '#!/bin/sh\n' >"$work/true"
chmod 755 "$work" "$work/true"
bg docker run --rm --name "$name-test" "${limits[@]}" -v "$work/true:/usr/bin/tesseract:ro" -v "$work/test:/test:ro" -e PANOPTES_TEST_OCR_STARTS="${STARTS:-1000}" \
	--entrypoint /test "$name" -test.v -test.run '^TestStartingToRead$'

# One that a picture has taken over: it answers as it should, and leaves something that waits for the
# next picture.
doing="ending what a picture has left behind"
cat >"$work/tesseract" <<'SH'
#!/bin/sh
(while :; do cat /run/panoptes-ocr/* >/dev/null 2>&1; sleep 1; done </dev/null >/dev/null 2>&1 &)
cat >/dev/null
printf 'Example Storage\nUser name\nPassword\nRemember me\nFirmware 7.2.1\n'
SH
chmod 755 "$work/tesseract"
reader -v "$work/tesseract:/usr/bin/tesseract:ro"
read_page
alone

# And one that tries to write into a file that's shared with the worker. It could say there that it's
# done, while it still waits for the next picture. It can't write in the ordinary way, but a file that's
# mapped into memory has no such limit. It can't change the limits of the reader either, which would last
# longer than this picture. If nothing of that works, it answers as it should.
doing="keeping a picture from forging an answer"
cat >"$work/forger" <<'PERL'
#!/usr/bin/perl
use strict;
$SIG{XFSZ} = 'IGNORE';
1 while read STDIN, my $picture, 65536;
sub done { print "$_[0]\n"; exit }
open my $f, '+<', '/run/panoptes-ocr/picture.pgm' or done("there's no file to write to: $!");
defined syswrite($f, 'x') and done('it can write to the shared directory');
for my $flags (1, 3) { # MAP_SHARED and MAP_SHARED_VALIDATE
	syscall(9, 0, 4096, 3, $flags, fileno $f, 0) == -1 or done('it can write through shared memory');
}
syscall(9, 0, 4096, 3, 2, fileno $f, 0) != -1 or done("it can't map anything, so this shows nothing: $!");
my $limit = pack 'QQ', 512, 512; # how many files it can have open
syscall(302, 1, 7, $limit, 0) == -1 or done('it can limit the reader');
print "Example Storage\nUser name\nPassword\nRemember me\nFirmware 7.2.1\n";
PERL
chmod 755 "$work/forger"
reader -v "$work/forger:/usr/bin/tesseract:ro"
read_page
alone
