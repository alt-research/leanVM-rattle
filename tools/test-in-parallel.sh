#!/bin/bash
# tools/test-in-parallel.sh //PACKAGE:NAME_test [JOBS]: runs the tests of a `rattle_test` several at a time.
#
# Rattle runs a crate's tests one after another. This builds the same target, and gives each test to Rattle's own
# runner by itself, JOBS at once (as many as there are processors, if it isn't said). It exits with 1 on a failure.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:?the label of a rattle_test}
export JOBS=${2:-$(nproc)}
# The tests of the aggregation read it, from the folder that they run in.
export LEANVM_COMPILED_GUEST=${LEANVM_COMPILED_GUEST:-$PWD/guest/compiled.txt}

bazel build "$target"
package=${target#//}
script=$(bazel info bazel-bin)/${package/://}.sh
# The last line of the test's script: exec RUNNER HARNESS IO_HARNESS LIST "$@"
read -r _ runner harness io_harness list _ < <(tail -n 1 "$script")
cd "$script.runfiles/_main"
export runner harness io_harness

results=$(mktemp -d)
trap 'rm -r "$results"' EXIT
export results
one() {
  printf '%s\n' "$1" > "$results/$2.list"
  local start=$SECONDS status=0
  "$runner" "$harness" "$io_harness" "$results/$2.list" 72000 > "$results/$2.out" 2>&1 || status=$?
  grep -vE '^[0-9]+ passed' "$results/$2.out" | sed "1s/\$/  $((SECONDS - start)) s/"
  echo "$status" > "$results/$2.status"
}
export -f one
number=0
while IFS= read -r line; do
  number=$((number + 1))
  printf '%s\0%s\0' "$line" "$number"
done < "$list" | xargs -0 -n 2 -P "$JOBS" bash -c 'one "$1" "$2"' one

total=$(wc -l < "$list")
failed=$(cat "$results"/*.status | grep -cvx 0 || true)
ignored=$(cat "$results"/*.out | grep -c '^ignored ' || true)
passed=$((total - failed - ignored))
echo "$passed passed, $failed failed, $ignored ignored"
[ "$failed" = 0 ] && [ "$passed" -gt 0 ]
