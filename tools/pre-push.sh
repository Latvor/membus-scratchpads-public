#!/bin/sh
# membus-scratchpads verification adapter
set -eu

root=$(git rev-parse --show-toplevel)
prior="$(dirname -- "$0")/pre-push.before-scratchpads"
: "${EVAL_LAUNCHER_SCRATCH:?Set EVAL_LAUNCHER_SCRATCH to a private verification directory}"
scratch=$(cd -- "$EVAL_LAUNCHER_SCRATCH" && pwd -P)
umask 077
input=$(mktemp "$scratch/pre-push.XXXXXXXX")
trap 'rm -f -- "$input"' EXIT
trap 'exit 1' HUP INT TERM

cat > "$input"
"$prior" "$@" < "$input"
python -B "$root/tools/verify.py" check-push < "$input"
