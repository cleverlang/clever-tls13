#!/usr/bin/env bash
# One heavy command at a time on this host: runs CMD under the host-wide lock
# /tmp/clever-heavy.lock (override: CLEVER_HEAVY_LOCK), first come first served.
#
# The pattern is cleverlang's tools/heavy.sh (a lock directory taken with `mkdir`, a queue of
# tickets so a late command never overtakes an earlier one, a dead owner's lock taken over).
# This repository never writes into the cleverlang checkout, so it does not take that
# checkout's own lock (in its .git); it does wait, read-only, while that lock is held, so a
# benchmark here never runs beside a cleverlang build or test suite.
#
#   tools/heavy.sh CMD ARG...
#   HEAVY_MAX_LOAD=N tools/heavy.sh ...   also wait (up to HEAVY_LOAD_WAIT s, default 600)
#                                         until the 1-minute load average is below N
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
lock=${CLEVER_HEAVY_LOCK:-/tmp/clever-heavy.lock}
queue="$lock.queue"
lang=${CLEVERLANG:-$here/../cleverlang}
langlock="$lang/.git/clever-heavy.lock"
[[ $# -gt 0 ]] || { echo "usage: tools/heavy.sh CMD ARG..." >&2; exit 2; }

mkdir -p "$queue"
ticket="$queue/$(date +%s)-$(printf '%07d' $$)"
echo $$ > "$ticket"
trap 'rm -f "$ticket"' EXIT
trap 'exit 130' INT TERM

# is this the oldest ticket whose owner is alive? (tickets of dead owners are removed)
first_in_line() {
  local t owner
  for t in $(ls "$queue" | sort); do
    owner=$(cat "$queue/$t" 2>/dev/null || true)
    if [[ -z $owner ]] || ! kill -0 "$owner" 2>/dev/null; then
      rm -f "$queue/$t"
      continue
    fi
    [[ $queue/$t == "$ticket" ]]
    return
  done
  return 1
}

# the cleverlang checkout's lock, observed only: held by a live process?
lang_busy() {
  [[ -d $langlock ]] || return 1
  local owner
  owner=$(cat "$langlock/pid" 2>/dev/null || true)
  [[ -n $owner ]] && kill -0 "$owner" 2>/dev/null
}

waited=0
until first_in_line && ! lang_busy && mkdir "$lock" 2>/dev/null; do
  owner=$(cat "$lock/pid" 2>/dev/null || true)
  if [[ -d $lock && -n $owner ]] && ! kill -0 "$owner" 2>/dev/null; then
    echo "heavy: the lock's owner (pid $owner) is gone; taking it over" >&2
    rm -rf "$lock"
    continue
  fi
  if (( waited % 30 == 0 )); then
    what=$(cat "$lock/what" 2>/dev/null || true)
    lang_busy && what="cleverlang: $(cat "$langlock/what" 2>/dev/null || echo '?')"
    echo "heavy: waiting for ${what:-another session} (${waited}s, $(ls "$queue" | wc -l | tr -d ' ') in line)" >&2
  fi
  sleep 2
  waited=$((waited + 2))
done
rm -f "$ticket"
echo $$ > "$lock/pid"
echo "$(basename "$here"): $*" > "$lock/what"
trap 'rm -rf "$lock"' EXIT
(( waited > 0 )) && echo "heavy: got the lock after ${waited}s" >&2

if [[ -n ${HEAVY_MAX_LOAD:-} ]]; then
  limit=${HEAVY_LOAD_WAIT:-600}; t=0
  while :; do
    load=$(sysctl -n vm.loadavg | awk '{print $2}')
    awk -v l="$load" -v m="$HEAVY_MAX_LOAD" 'BEGIN { exit !(l < m) }' && break
    (( t >= limit )) && { echo "heavy: load $load still >= $HEAVY_MAX_LOAD after ${t}s; running anyway" >&2; break; }
    (( t % 60 == 0 )) && echo "heavy: load $load >= $HEAVY_MAX_LOAD, waiting" >&2
    sleep 5; t=$((t + 5))
  done
fi

caffeinate -i "$@"
