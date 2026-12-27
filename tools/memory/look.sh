#!/bin/bash
# tools/memory/look.sh [--stack] [PROGRAM]: how many copies of secrets each secret-key operation leaves in memory, for
# one random key. look.py says how it counts. PROGRAM is tests/timing, as Rattle builds it:
#
#   bazel build //tests/timing:secret_timing
#   tools/memory/look.sh bazel-bin/tests/timing/secret_timing.verdict
#
# Without one, it builds the program with cargo. It needs x86-64 Linux with gdb and its Python. It exits with 1 if a
# copy is left outside the stack, or with --stack anywhere.
set -euo pipefail
cd "$(dirname "$0")/../.."
STACK=0
if [ "${1:-}" = --stack ]; then
  STACK=1
  shift
fi
export STACK
if [ $# = 0 ]; then
  CARGO_PROFILE_RELEASE_DEBUG=line-tables-only cargo build -q --release -p secret_timing --target-dir target/timing
  set -- target/timing/release/secret_timing
fi
KEY=$(mktemp)
export KEY
trap 'rm -f "$KEY"' EXIT
head -c 32 /dev/urandom > "$KEY"
# gdb's own lines, such as "Program stopped.", don't have a colon after an operation's name.
status=0
out=$(gdb -q -batch -x tools/memory/look.py "$(readlink -f "$1")" 2>&1) || status=$?
grep -E '^(xmss|sphincs|vrf)-[a-z]+: |^memory: ' <<< "$out" || { echo "$out" >&2; exit 2; }
grep -q '^memory: ' <<< "$out" || { echo "$out" >&2; exit 2; }
exit "$status"
