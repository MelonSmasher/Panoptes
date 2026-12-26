# shellcheck shell=bash
# Whether this machine has room for more. It isn't ours alone: if its memory runs out, the kernel
# may end something of somebody else's. So whatever starts a train, a VM, an end-to-end stack, a
# self-test or a workstream's container asks here first, and waits while there isn't enough.
#
# It needs nothing else of the tools, because tools/e2e/run.sh and deploy/vm/run-test.sh also run
# from a checkout. Settings, in GB:
#   PANOPTES_MEM_START    available memory it takes to start something (default 12)
#   PANOPTES_MEM_CONTAINER  ... to start only a workstream's container, which is small until something runs in it (default 8)
#   PANOPTES_MEM_SECOND   ... to start a second train (default 25)
#   PANOPTES_MEM_ALERT    below this, there's an alert, and the second train stops (default 6)
#   PANOPTES_DISK_START   free disk space it takes to start something (default 50)
#   PANOPTES_DISK_ALERT   below this, there's an alert (default 100)
#   PANOPTES_DISK_NOTICE  below this, whoever looks after the trains hears that Docker is about to
#                         clear its build cache (default 175)
#   PANOPTES_E2E_STACKS   how many end-to-end stacks may be up at once (default 2)
#   PANOPTES_ROOM         "off" starts everything right away. That's for the self-test, which
#                         waits once, before all of it.
room_settings() {
	MEM_START=${PANOPTES_MEM_START:-12} MEM_CONTAINER=${PANOPTES_MEM_CONTAINER:-8} MEM_SECOND=${PANOPTES_MEM_SECOND:-25} MEM_ALERT=${PANOPTES_MEM_ALERT:-6}
	DISK_START=${PANOPTES_DISK_START:-50} DISK_ALERT=${PANOPTES_DISK_ALERT:-100} DISK_NOTICE=${PANOPTES_DISK_NOTICE:-175}
}
room_settings
E2E_STACKS=${PANOPTES_E2E_STACKS:-2}
ROOM=${PANOPTES_ROOM:-on}
ROOM_FREE=${PANOPTES_ROOM_FREE:-} # a file with both numbers, for the self-test
ROOM_DIR=${PANOPTES_ROOM_DIR:-/tmp/panoptes-room-$(id -u)}
ROOM_PAUSE=${PANOPTES_ROOM_PAUSE:-10} # seconds until what was started last shows in the numbers
ROOM_POLL=${PANOPTES_ROOM_POLL:-5}
ROOM_WAIT=${PANOPTES_ROOM_WAIT:-3600} # seconds until a ws gives up; 0 is never
# For the scripts that this one starts: resources.env doesn't export anything.
export PANOPTES_MEM_START=$MEM_START PANOPTES_MEM_SECOND=$MEM_SECOND PANOPTES_MEM_ALERT=$MEM_ALERT \
	PANOPTES_DISK_START=$DISK_START PANOPTES_DISK_ALERT=$DISK_ALERT PANOPTES_DISK_NOTICE=$DISK_NOTICE PANOPTES_E2E_STACKS=$E2E_STACKS

# room_free: the available memory and the free disk space, in whole GB.
room_free() {
	local disk
	# Whoever compares several things with it measures once: see take_turn.
	if [[ -n ${ROOM_NOW:-} ]]; then
		echo "$ROOM_NOW"
		return
	fi
	if [[ -n $ROOM_FREE ]]; then
		cat "$ROOM_FREE"
		return
	fi
	# The repository's disk and Docker's, which may be the same.
	disk=$(df --output=avail -B1 "${GIT_COMMON:-/}" /var/lib/docker 2>/dev/null | tail -n +2 | sort -n | head -n1)
	echo "$(awk '/^MemAvailable:/ {print int($2 / 1048576)}' /proc/meminfo) $((disk / 1073741824))"
}

# train_needs: how many GB the train that runs may still take until its peak. `promote` writes that down every few seconds, and what's
# older, or from one that's gone, doesn't count. The train itself, and what belongs to it, doesn't ask.
train_needs() {
	local f=$ROOM_DIR/train pid gb _
	[[ -z ${PANOPTES_ROOM_FIRST:-} && -f $f ]] && read -r pid gb _ <"$f" && [[ $gb =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null &&
		(($(date +%s) - $(stat -c %Y "$f" 2>/dev/null || echo 0) < 60)) || gb=0
	echo "$gb"
}

# room_short [GB]: says what there's too little of to start something. Nothing means go ahead.
room_short() {
	local mem disk need=${1:-$MEM_START} train
	[[ $ROOM != off ]] || return 0
	read -r mem disk < <(room_free) || true
	train=$(train_needs)
	if ((mem < need)); then
		echo "only $mem GB of memory are available, and it takes $need"
	elif ((mem - train < need)); then
		echo "only $mem GB of memory are available, the train may still need $train of them, and it takes $need"
	elif ((disk < DISK_START)); then
		echo "only $disk GB of disk space are free, and it takes $DISK_START"
	fi
}

# room_above GB: whether there's more than that. If not, it says why. Unlike take_room, this lets
# everybody through at once.
room_above() {
	local why
	why=$(room_short "$1")
	[[ -z $why ]] || {
		echo "$why"
		return 1
	}
}

room_dir() {
	[[ -d $ROOM_DIR ]] || mkdir -m 700 "$ROOM_DIR" 2>/dev/null || true
	[[ -d $ROOM_DIR && -O $ROOM_DIR && ! -L $ROOM_DIR ]] || {
		echo "$ROOM_DIR isn't ours" >&2
		return 1
	}
	mkdir -p "$ROOM_DIR/waiting" "$ROOM_DIR/stacks" "$ROOM_DIR/first"
}

# A train goes first, and so do its VMs and end-to-end tests: `promote` sets PANOPTES_ROOM_FIRST for all of them. While one of
# them waits, there's a file with the GB that it needs in first/, which it touches with each look.
#
# room_look: sets MEM_NOW and DISK_NOW, and TRAIN_NOW to what the train may still need. For whoever looks again and again: it starts no
# process, except every 20 seconds for the disk. With 45 ws in line, their looks took 2.5 CPUs, and everybody waited for those.
room_look() {
	local key value _ pid gb at
	MEM_NOW=0 TRAIN_NOW=0
	if [[ -n $ROOM_FREE ]]; then
		read -r MEM_NOW DISK_NOW <"$ROOM_FREE" || true
	else
		while read -r key value _; do
			[[ $key != MemAvailable: ]] || { MEM_NOW=$((value / 1048576)) && break; }
		done </proc/meminfo
		if ((EPOCHSECONDS - ${DISK_AT:-0} >= 20)); then
			read -r _ DISK_NOW < <(room_free) || true
			DISK_AT=$EPOCHSECONDS
		fi
	fi
	[[ -z ${PANOPTES_ROOM_FIRST:-} && -f $ROOM_DIR/train ]] || return 0
	read -r pid gb at <"$ROOM_DIR/train" 2>/dev/null || true
	[[ ${gb:-} =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null || return 0
	[[ -n $at ]] || at=$(stat -c %Y "$ROOM_DIR/train" 2>/dev/null || echo 0)
	((EPOCHSECONDS - at >= 60)) || TRAIN_NOW=$gb
}

# memory_pressed: sets WHY, and is true while programs wait for memory for much of the time. Whatever the numbers say, more of them would make
# it worse for all then, the owner's too. The last 10 seconds show it early. A train goes on.
memory_pressed() {
	local line="" most=${PANOPTES_MEM_PRESSURE_MOST:-10}
	WHY=""
	[[ -z ${PANOPTES_ROOM_FIRST:-} ]] || return 1
	{ read -r line <"${PANOPTES_MEM_PRESSURE:-/proc/pressure/memory}"; } 2>/dev/null || true
	[[ $line =~ ^some\ avg10=([0-9]+)[.0-9]*\ avg60=([0-9]+) ]] && ((BASH_REMATCH[1] >= most || BASH_REMATCH[2] >= most)) || return 1
	WHY="programs on this machine wait for memory ${BASH_REMATCH[2]}% of the last minute, and ${BASH_REMATCH[1]}% of the last 10 seconds"
}

# short_now GB: room_short after a room_look. It sets WHY, and is true if there's too little.
short_now() {
	WHY=""
	[[ $ROOM != off ]] || return 1
	if memory_pressed; then
		: # it has set WHY
	elif ((MEM_NOW < $1)); then
		WHY="only $MEM_NOW GB of memory are available, and it takes $1"
	elif ((MEM_NOW - TRAIN_NOW < $1)); then
		WHY="only $MEM_NOW GB of memory are available, the train may still need $TRAIN_NOW of them, and it takes $1"
	elif ((DISK_NOW < DISK_START)); then
		WHY="only $DISK_NOW GB of disk space are free, and it takes $DISK_START"
	fi
	[[ -n $WHY ]]
}

# first_now: first_waits after a room_look, in the same way.
first_now() {
	local f need at
	WHY=""
	[[ $ROOM != off && -z ${PANOPTES_ROOM_FIRST:-} ]] || return 1
	for f in "$ROOM_DIR"/first/*; do
		kill -0 "${f##*/}" 2>/dev/null || continue
		read -r need at <"$f" 2>/dev/null || continue
		[[ -n $at ]] || at=$(stat -c %Y "$f" 2>/dev/null || echo 0)
		((EPOCHSECONDS - at < 4 * ROOM_POLL + 5 && MEM_NOW >= need)) || continue
		WHY="a train waits, and goes first"
		return 0
	done
	return 1
}

# first_waits: says so if one waits and there's enough memory for it. If there isn't, whoever needs less may start.
first_waits() {
	local f mem _
	[[ $ROOM != off && -z ${PANOPTES_ROOM_FIRST:-} ]] || return 0
	read -r mem _ < <(room_free) || true
	for f in "$ROOM_DIR"/first/*; do
		kill -0 "${f##*/}" 2>/dev/null && (($(date +%s) - $(stat -c %Y "$f" 2>/dev/null || echo 0) < 4 * ROOM_POLL + 5)) || continue
		((mem < $(cut -d " " -f 1 "$f" 2>/dev/null || echo 9999))) || {
			echo "a train waits, and goes first"
			return
		}
	done
}

# take_room [GB]: whether something may start now; if not, it says why. While memory is short,
# they start one after the other, because it takes a moment until the numbers show the last one.
take_room() {
	local why mem _
	[[ $ROOM != off ]] || return 0
	room_dir || return 1
	(
		flock 8
		why=$(room_short "$@")
		[[ -n $why ]] || ! memory_pressed || why=$WHY
		if [[ -z $why ]]; then
			read -r mem _ < <(room_free)
			if ((mem < 2 * MEM_START && $(date +%s) - $(stat -c %Y "$ROOM_DIR/started" 2>/dev/null || echo 0) < ROOM_PAUSE)); then
				why="something else has just started"
			else
				why=$(first_waits)
			fi
		fi
		[[ -z $why ]] || {
			[[ -z ${PANOPTES_ROOM_FIRST:-} ]] || echo "${1:-$MEM_START} $EPOCHSECONDS" >"$ROOM_DIR/first/$$"
			echo "$why"
			exit 1
		}
		rm -f "$ROOM_DIR/first/$$"
		touch "$ROOM_DIR/started"
	) 8>>"$ROOM_DIR/lock"
}

# room_says TEXT: where a wait is announced. `promote` has its own.
room_says() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$1" >&2; }

# await WHAT SECONDS CMD...: waits until CMD succeeds, and says why it waits, which is what CMD
# prints. Fails after SECONDS; 0 is for as long as it takes. `promote status` lists who waits.
await() {
	local what=$1 limit=$2 why begun=$SECONDS said="" file
	shift 2
	[[ $ROOM == off ]] || room_dir || return 1
	file=$ROOM_DIR/waiting/$BASHPID
	until why=$("$@"); do
		if [[ -z $said ]] || ((SECONDS - said >= 300)); then
			room_says "$what waits: $why"
			said=$SECONDS
		fi
		[[ -e $file ]] || printf '%s %s\n' "$(date +%s)" "$what" >"$file" 2>/dev/null || true
		if ((limit > 0 && SECONDS - begun >= limit)); then
			rm -f "$file"
			return 1
		fi
		sleep "$ROOM_POLL"
	done
	[[ -z $said ]] || room_says "$what goes on, after $((SECONDS - begun)) s"
	rm -f "$file"
}
# await_room WHAT [SECONDS [GB]]. What a builder thread starts for one command is small and belongs together, so it asks once
# for all of it; each on its own had to wait for the others' pause.
await_room() {
	[[ -z ${ROOM_TAKEN:-} ]] || return 0
	local need=${3:-$MEM_START}
	# A run that has its turn has been let in with all that belongs to it. Its services are small, so it only takes what always stays free.
	# Without a turn, it's a command that isn't a test, and what it starts is as small.
	if [[ -n ${TURN_CLASS:-} ]]; then need=${MEM_FREE:-6}; elif ${THREAD_SET:-false} && [[ -z ${3:-} ]]; then need=$MEM_CONTAINER; fi
	await "$1" "${2:-0}" take_room "$need" || return 1
	if ${THREAD_SET:-false}; then ROOM_TAKEN=1; fi
}

# room_waiting: who waits, as lines of "<since> <what>".
room_waiting() {
	local f
	for f in "$ROOM_DIR"/waiting/*; do
		[[ -e $f ]] || continue
		if kill -0 "${f##*/}" 2>/dev/null; then cat "$f"; else rm -f "$f"; fi
	done
}

# take_stack PROJECT: whether one more end-to-end stack may start; if so, PROJECT is noted as
# one. Stacks that something else started count too: every real one has an OpenSearch.
take_stack() {
	[[ $ROOM != off ]] || return 0
	room_dir || return 1
	(
		flock 8
		local f up
		for f in "$ROOM_DIR"/stacks/*; do
			[[ -e $f ]] || continue
			kill -0 "$(<"$f")" 2>/dev/null || rm -f "$f"
		done
		up=$({
			ls "$ROOM_DIR/stacks"
			docker ps --filter label=com.docker.compose.service=opensearch --format '{{.Label "com.docker.compose.project"}}' | grep '^panoptes-e2e-'
		} | sort -u | grep -cvxF -- "$1") || true
		((up < E2E_STACKS)) || {
			echo "$up end-to-end stacks are up already"
			exit 1
		}
		echo "$$" >"$ROOM_DIR/stacks/$1"
		echo "$(date +%Y-%m-%dT%H:%M:%S) $1 ${2:-}" >>"$ROOM_DIR/runs.log" # who starts how many
	) 8>>"$ROOM_DIR/lock"
}
leave_stack() { rm -f "$ROOM_DIR/stacks/$1"; }
