#!/usr/bin/env bash
# One heavy command at a time on this host: runs CMD under the host-wide lock of the
# cleverlang checkout next to this repository (its tools/heavy.sh, whose lock lives in
# cleverlang's .git, so builds, test suites, benchmarks and proofs of both repositories
# never overlap). Without that checkout the command just runs.
#   tools/heavy.sh CMD ARG...
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
lang=${CLEVERLANG:-$here/../cleverlang}
if [[ -x $lang/tools/heavy.sh ]]; then
  cmd=$(printf '%q ' "$@")
  cd "$lang" && exec tools/heavy.sh bash -c "cd $(printf '%q' "$here") && $cmd"
fi
exec "$@"
