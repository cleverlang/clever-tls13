#!/usr/bin/env bash
# `clever prove FILE` with a memory ceiling: the run (and the SAT solver it starts) is
# killed when their resident memory passes PROVE_MAX_MB (default 6000), so a law whose
# bit-blasting explodes fails instead of exhausting the host. Proof results are cached in
# out/prove-cache. Output: clever's report, then `prove: peak N MB` (or the kill).
#   tools/prove.sh zstd/FILE.clvr [OUT.json]
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
src=$1
out=${2:-$here/out/$(basename "$src" .clvr).proofs.json}
max_kb=$(( ${PROVE_MAX_MB:-6000} * 1024 ))
mkdir -p "$here/out/prove-cache"
log=$(mktemp)
"$here/tools/clever.sh" prove "$src" -o "$out" --cache "$here/out/prove-cache" > "$log" 2>&1 &
pid=$!
tree_rss() {  # resident KB of pid and all its descendants
  local p=$1 total=0 kid
  total=$(/bin/ps -o rss= -p "$p" 2>/dev/null | tr -d ' ')
  total=${total:-0}
  for kid in $(pgrep -P "$p"); do total=$(( total + $(tree_rss "$kid") )); done
  echo "$total"
}
peak=0
while kill -0 "$pid" 2>/dev/null; do
  rss=$(tree_rss "$pid")
  (( rss > peak )) && peak=$rss
  if (( rss > max_kb )); then
    pkill -TERM -P "$pid"; kill -TERM "$pid" 2>/dev/null
    cat "$log"; rm -f "$log"
    echo "prove: killed at $(( rss / 1024 )) MB (ceiling ${PROVE_MAX_MB:-6000} MB)"
    exit 9
  fi
  sleep 0.2
done
wait "$pid"
code=$?
cat "$log"; rm -f "$log"
echo "prove: peak $(( peak / 1024 )) MB"
exit $code
