#!/usr/bin/env bash
# Runs Go tests for one tier, inside the panoptes-dev container, and runs what failed again,
# up to twice, so that `promote` can tell a flaky test from a broken one.
#
#   gotest.sh <events.json> <packages> [go test flags...]
#
# gotestsum can rerun by itself, but it also reruns a package that hung until its timeout.
# One such test cost a train 11 minutes. So this decides what's worth another run:
#   - never a package that timed out, crashed or was killed, or that failed outside a test
#   - nothing at all after a data race, or when many tests failed: that's no flake
# The events of every run go into the one file, in order, so a test's last result counts.
#
# FRESH in the environment has the directories of packages whose results can't be reused, and LIMITS
# the packages that get more time than the others, as "480s=<package>,<package> 960s=<package>".
# They run next to the others, with a time limit of their own: Go keeps results for each limit, so
# a longer one for all would throw away every result.
#
# What tools/verify/more-at-once.txt lists runs next to the others too, with more of its tests at a time than there are CPUs.
set -uo pipefail
events=$1 packages=$2
shift 2
reruns=2 many=10

run() { # run EVENTS FLAGS_AND_PACKAGES...
	local file=$1
	shift
	gotestsum --jsonfile "$file" --format pkgname-and-test-fails --packages "$packages" -- "$@"
}

# time_for PACKAGE...: the flag for the time that these get, if it isn't the usual one.
time_for() {
	local group pkg most=0
	for group in ${LIMITS:-}; do
		for pkg in "$@"; do
			[[ ,${group#*=}, != *",$pkg,"* ]] || ((${group%%s=*} <= most)) || most=${group%%s=*}
		done
	done
	((most == 0)) || echo "-timeout ${most}s"
}

# more_at_once: the packages that get more places, as lines of "<directory> <places>".
more_at_once() { sed -n 's/^\([^# ][^ ]*\) \([0-9][0-9]*\)\( .*\)\{0,1\}$/\1 \2/p' "$(dirname "$0")/more-at-once.txt" 2>/dev/null; }

# run_all EVENTS FLAGS...: each group of packages with its own limit.
run_all() {
	local file=$1 group all mine n=0 rc=0 pid dir places module
	local -a pids=()
	shift
	if [[ (-z ${LIMITS:-} && -z $(more_at_once)) || $packages != ./... ]]; then
		# shellcheck disable=SC2046,SC2086 # flags, and a list of packages
		run "$file" "$@" $(time_for $packages)
		return
	fi
	# shellcheck disable=SC2046
	all=$(go list $("$(dirname "$0")/flags" build) ./...)
	module=$(go list -m)
	while read -r dir places; do
		grep -qxF "$module/$dir" <<<"$all" || continue
		n=$((n + 1))
		# shellcheck disable=SC2046
		packages=$module/$dir run "$file.$n" "$@" $(time_for "$module/$dir") -parallel "$places" >"$file.$n.log" 2>&1 &
		pids+=("$!")
		all=$(grep -vxF "$module/$dir" <<<"$all")
	done < <(more_at_once)
	for group in ${LIMITS:-}; do
		mine=$(tr , '\n' <<<"${group#*=}" | grep -xFf <(echo "$all") | tr '\n' ' ')
		[[ -n $mine ]] || continue
		n=$((n + 1))
		packages=${mine% } run "$file.$n" "$@" -timeout "${group%%=*}" >"$file.$n.log" 2>&1 &
		pids+=("$!")
		all=$(grep -vxFf <(tr ' ' '\n' <<<"${mine% }") <<<"$all")
	done
	packages=$(tr '\n' ' ' <<<"$all" | sed 's/ $//') run "$file" "$@" || rc=$?
	for pid in "${pids[@]}"; do wait "$pid" || rc=$?; done
	for ((; n > 0; n--)); do
		cat "$file.$n.log"
		cat "$file.$n" >>"$file"
		rm -f "$file.$n" "$file.$n.log"
	done
	return "$rc"
}

# With STOP=1, it doesn't go on to the end once a failure is sure: the test fails twice more by itself, next to the others. The train can't be
# published as it is then, and waiting for the rest took up to a quarter of an hour. The file `stopped` next to the events says which tier it
# was, and the other tier stops for it too. The events are then only of the packages that have passed, and of that one test. promote looks at it
# once more, and if nobody is put out, it runs everything again, without STOP.
stopped=$(dirname "$events")/stopped tier=$(basename "$events" .json)

# end_run: ends what run_all has started. The runs that make sure don't have the mark.
end_run() {
	local sig p
	for sig in TERM KILL; do
		for p in /proc/[0-9]*; do
			! tr '\0' '\n' <"$p/environ" 2>/dev/null | grep -qxF "GOTEST_RUN=$mark" || kill "-$sig" "${p#/proc/}" 2>/dev/null
		done
		[[ $sig == KILL ]] || sleep 2
	done
}

# sure_ones PACKAGE TEST...: which of these fail twice in a row without the rest of the package. Nothing if one of them ends the program.
sure_ones() {
	local pkg=$1 left n
	shift
	left=$(printf '%s\n' "$@")
	for n in 1 2; do
		# Not longer than this: the tier waits for it. One that hangs is left to the end of the tier.
		! packages=$pkg run "$events.sure" "${flags[@]}" -count=1 -timeout "${SURE_WITHIN:-3m}" -run "^($(paste -sd '|' <<<"$left"))\$" >"$events.sure.log" 2>&1 || return 0
		# If it can't be found, or doesn't get that far, that's no failure of this test. A data race has rules of its own.
		left=$(jq -rRn --arg left "$left" '[inputs | fromjson?]
			| if any(.[]; .Action == "output" and (.Output | test("^WARNING: DATA RACE|^panic: |^fatal error: |signal: "))) then empty
			  else ([.[] | select(.Action == "fail" and .Test) | {(.Test): true}] | add // {}) as $bad | $left | split("\n")[] | select($bad[.]) end' "$events.sure")
		[[ -n $left ]] || return 0
	done
	echo "$left"
}

# new_failures: the tests that have failed since the last call, and that nobody has looked into, as lines of "<package> <test>".
declare -A from=() seen=()
new_failures() {
	local f size
	for f in "$events" "$events".[0-9] "$events".[0-9][0-9]; do
		[[ -s $f ]] || continue
		size=$(stat -c %s "$f")
		tail -c "+$((${from[$f]:-0} + 1))" "$f" | grep '"Action":"fail"' | jq -Rr 'fromjson? | select(.Test) | "\(.Package) \(.Test | split("/")[0])"'
		# A little further back than the end, because the last line may be half written.
		from[$f]=$((size > 65536 ? size - 65536 : 0))
	done >"$events.failed"
	sort -u "$events.failed"
}

# look_into: makes sure of each new failure. Adds those that are sure to SURE. Those of one package run together: they can be two entries' doing, and
# each would cost a train of its own.
SURE=()
look_into() {
	local pkg tests test sure
	local -a new
	while read -r pkg tests; do
		new=()
		for test in $tests; do
			# So many are no single test's doing, and the end of the tier sorts it out.
			[[ -z ${seen[$pkg $test]:-} ]] && ((${#seen[@]} < many)) || continue
			seen[$pkg $test]=1 new+=("$test")
		done
		((${#new[@]} > 0)) || continue
		sure=$(sure_ones "$pkg" "${new[@]}")
		if [[ -z $sure ]] && ((${#new[@]} > 1)); then sure=$(sure_ones "$pkg" "${new[0]}"); fi
		[[ -n $sure ]] || continue
		mapfile -t -O "${#SURE[@]}" SURE < <(sed "s|^|$pkg |" <<<"$sure")
		cat "$events.sure" >>"$events.sures"
	done < <(new_failures | awk '!($1 in t) { order[++n] = $1 } { t[$1] = t[$1] " " $2 } END { for (i = 1; i <= n; i++) print order[i] t[order[i]] }')
}

# until_sure PID: watches the events for as long as that process lives. Returns 0 if failures are sure, and 2 if only the other tier
# has some. Before it stops, everything that has failed by then is looked into, in both tiers: another entry's failure
# would cost a round of its own.
until_sure() {
	rm -f "$events.sures"
	while kill -0 "$1" 2>/dev/null; do
		sleep 2
		look_into
		if ((${#SURE[@]} > 0)) || [[ -e $stopped ]]; then
			# It takes a while to make sure, and the tests go on meanwhile.
			look_into
			((${#SURE[@]} == 0)) || return 0
			return 2
		fi
	done
	return 1
}

if [[ ${STOP:-0} == 1 && $packages == ./... ]]; then
	mark=$$-$(date +%s) flags=("$@") rc=0
	(
		export GOTEST_RUN=$mark
		run_all "$events" "$@"
	) &
	all=$!
	until_sure "$all"
	case $? in
	0)
		# As it was before they were stopped, because Go says of a package that is ended that it has failed.
		cat "$events" "$events".[0-9] "$events".[0-9][0-9] >"$events.before" 2>/dev/null
		echo "$tier" >>"$stopped"
		end_run
		wait "$all" 2>/dev/null
		{
			jq -cRn --arg sure "$(printf '%s\n' "${SURE[@]}")" '
				[inputs | fromjson? | select(.Package)] as $ev
				| ([$ev[] | select((has("Test") | not) and (.Action == "pass" or .Action == "skip")) | .Package] | unique | map({(.): true}) | add // {}) as $good
				| ($sure | split("\n") | map({(.): true}) | add) as $bad
				| $ev[] | select($good[.Package] or (.Test and $bad["\(.Package) \(.Test | split("/")[0])"]))' "$events.before"
			cat "$events.sures"
			printf '%s\n' "${SURE[@]}" | cut -d ' ' -f 1 | sort -u | jq -cR '{Time: (now | todate), Action: "fail", Package: ., Elapsed: 0}'
		} >"$events.new"
		rm -f "$events".[0-9] "$events".[0-9][0-9] "$events".[0-9]*.log "$events".{before,sure,sure.log,sures,failed}
		mv "$events.new" "$events"
		echo "== stopped: these have failed three times"
		printf '==   %s\n' "${SURE[@]}"
		exit 1
		;;
	2)
		end_run
		wait "$all" 2>/dev/null
		echo "== stopped, because a failure in $(cat "$stopped") is sure"
		rm -f "$events".{sure,sure.log,sures,failed}
		exit 1
		;;
	esac
	wait "$all" || rc=$?
	rm -f "$events".{sure,sure.log,sures,failed}
else
	run_all "$events" "$@"
	rc=$?
fi

# Those that must run and were only looked up.
if [[ -n ${FRESH:-} ]]; then
	module=$(go list -m)
	stale=$(jq -Rr --arg fresh " $FRESH " --arg module "$module/" 'fromjson? | select(.Action == "output" and .Test == null and (.Output | endswith("(cached)\n")))
		| .Package | select(ltrimstr($module) as $d | $fresh | contains(" \($d) "))' "$events" | sort -u | tr '\n' ' ')
	if [[ -n $stale ]]; then
		echo "== running these anyway, because other files of theirs changed: $stale"
		# shellcheck disable=SC2046,SC2086
		packages=${stale% } run "$events.fresh" "$@" -count=1 $(time_for $stale) || rc=$?
		cat "$events.fresh" >>"$events"
		rm -f "$events.fresh"
	fi
fi
((rc != 0)) || exit 0

# failures: the tests to run again, as {package, run}. Fails if there's nothing to gain.
failures() {
	jq -cRn --argjson many "$many" '
		[inputs | fromjson? | select(.Package)] as $ev
		| if any($ev[]; .Action == "output" and (.Output | test("^WARNING: DATA RACE"))) then empty else
		  [ $ev | group_by(.Package)[] | . as $p
		    | select(([ $p[] | select((has("Test") | not) and (.Action == "pass" or .Action == "fail")) ] | last | .Action) == "fail")
		    | { package: $p[0].Package,
		        stopped: (any($p[]; .Action == "output" and (.Output | test("^panic: |^fatal error: |^signal: |cannot allocate memory")))
		          # One that has begun and never ended has ended the program, and those after it never ran.
		          or ([ $p[] | select(has("Test") and (.Action | IN("run", "pass", "fail", "skip"))) ] | group_by(.Test) | any(.[]; last | .Action == "run"))),
		        tests: ([ $p[] | select(has("Test") and (.Test | contains("/") | not) and (.Action == "pass" or .Action == "fail")) ]
		                | group_by(.Test) | map(last | select(.Action == "fail") | .Test)) } ]
		  | if (map(.tests | length) | add // 0) > $many then empty else
		    .[] | select((.stopped | not) and (.tests | length > 0)) | {package, run: ("^(" + (.tests | join("|")) + ")$")} end end' "$events"
}

for ((n = 1; n <= reruns; n++)); do
	mapfile -t again < <(failures)
	((${#again[@]} > 0)) || break
	for one in "${again[@]}"; do
		packages=$(jq -r .package <<<"$one")
		echo "== running again ($n of $reruns): $packages $(jq -r .run <<<"$one")"
		# The last -run wins over the tier's own.
		# shellcheck disable=SC2046
		run "$events.again" "$@" -count=1 $(time_for "$packages") -run "$(jq -r .run <<<"$one")"
		# If it isn't found, that's no pass, though go test says "ok". The failure stays.
		if jq -eRn '[inputs | fromjson? | select(.Action == "run")] == []' "$events.again" >/dev/null; then
			echo "== error: nothing ran, although it did before"
		else
			# Part: only some tests of the package. promote looks for a run of all of them.
			jq -cR 'fromjson? | .Part = true' "$events.again" >>"$events"
		fi
		rm -f "$events.again"
	done
done

# Whatever still fails: a package whose last run didn't pass.
left=$(jq -cRn '[inputs | fromjson? | select(.Package and (has("Test") | not) and (.Action == "pass" or .Action == "fail" or .Action == "skip"))]
	| [group_by(.Package)[] | last | select(.Action == "fail") | .Package] | join(" ")' -r "$events")
if [[ -z $left ]] && [[ -s $events ]]; then
	echo "== everything that failed has passed since"
	exit 0
fi
echo "== still failing: ${left:-the run itself}"
exit "$rc"
