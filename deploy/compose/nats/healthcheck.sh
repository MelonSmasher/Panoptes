#!/bin/sh
# NATS's health check: healthcheck.sh [KiB that have to be free] [seconds that it has to have run] [its PID]
#
# Once the disk is full, NATS stores nothing more in the stream that noticed. It stays that way when
# there's room again, until it's restarted. So this stops it then, and Docker starts it again. While the
# disk is still full a restart wouldn't help, so it's left alone, and is only unhealthy. And if there's
# no room for another reason than df knows, it's restarted every ten minutes at most.
set -u
room=${1:-1048576} settled=${2:-600} pid=${3:-1}

wget -q -O /dev/null http://127.0.0.1:8222/healthz && exit 0

# wget doesn't show what comes with an error.
says=$(printf 'GET /healthz HTTP/1.0\r\n\r\n' | nc -w 3 127.0.0.1 8222)
case $says in
*'no space left on device'*) ;;
*) exit 1 ;;
esac

free=$(df -Pk /data | awk 'NR == 2 { print $4 }')
# How long NATS has run. Its start is field 22, in hundredths of a second since the host's.
ran=$(awk 'NR == FNR { up = $1; next } { sub(/.*\) /, ""); print int(up - $20 / 100) }' /proc/uptime "/proc/$pid/stat")
if [ "${free:-0}" -lt "$room" ]; then
	echo "The disk is full. NATS is restarted once $((room / 1024)) MB are free."
elif [ "${ran:-0}" -ge "$settled" ]; then
	echo "There's room on the disk again. Restarting NATS, because it doesn't store everything until then." | tee "/proc/$pid/fd/2"
	kill -TERM "$pid"
fi
exit 1
